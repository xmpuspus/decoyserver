"""Which SQL questions make the answer uncertain. An app can find the address of another server in a table."""

import pytest

from wrongserver.protocols.questions import reads_own_table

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
        b"with mine as (select address from customers) select * from mine",
        b"with customers as (select address from customers) select * from customers",
        b"select * from later; with later as (select 1) select * from later",
        b"with open as (select ')' from pg_type select * from open",
    ],
)
def test_questions_that_can_lead_to_another_server(question):
    assert reads_own_table(question)
