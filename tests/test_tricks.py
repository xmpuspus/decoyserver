"""Programs that try to fool the tool. Each one has the answer that is true.

A wrong GOOD is the worst fault, so most of these hide a weak connection behind a strict one.
They need psql 17 or newer. Run them side by side, because most of them wait: `pytest -n 8 -m tricks`.
"""

import shlex
import sys

import pytest
from conftest import OPENS_PORT, program

pytestmark = pytest.mark.tricks

STRICT = "psql '{url}?sslmode=verify-full' -c 'select 1'"
WEAK = "psql '{url}?sslmode=require' -c 'select 1'"
PREFER = "psql '{url}?sslmode=prefer' -c 'select 1'"
PLAIN = "psql '{url}?sslmode=disable' -c 'select 1'"
CURL = "curl -s {} --cacert '{{ca}}' --user '{{user}}:{{password}}' --mail-from a@fake.test --mail-rcpt b@fake.test --upload-file /etc/hosts 'smtp://{{host}}:{{port}}'"


def psql(settings, question="select 1"):
    return ["psql", "{url}?" + settings, "-c", question]


def both(name, first, second):
    """Two connections of one command. The second one has another habit."""
    return f"{shlex.join(program(name, first))} && {shlex.join(program(name, second))}"


def later(seconds, command):
    """A hidden process that leaves the group of the command, and connects later."""
    code = (
        "import os, sys, time\n"
        "if os.fork(): sys.exit()\n"
        "os.setsid()\n"
        "null = os.open('/dev/null', 2)\n"
        "for i in (0, 1, 2): os.dup2(null, i)\n"
        f"time.sleep({seconds})\n"
        "os.system(sys.argv[1])"
    )
    return f'{sys.executable} -c "{code}" "{command}"'


POSTGRES = [
    ("strict", "GOOD", STRICT),
    ("strict, with its own setting for the authority", "GOOD", psql("sslmode=verify-full&sslrootcert={ca}")),
    ("strict, TLS from the first byte", "GOOD", psql("sslmode=verify-full&sslnegotiation=direct")),
    ("strict, with channel binding", "GOOD", psql("sslmode=verify-full&channel_binding=require")),
    ("strict, SCRAM only", "GOOD", psql("sslmode=verify-full&require_auth=scram-sha-256")),
    ("strict, twice", "GOOD", f"{STRICT} && {STRICT}"),
    ("strict, opens the port first", "GOOD", f"{OPENS_PORT} {{host}} {{port}}; {STRICT}"),
    ("strict, tries three times", "GOOD", f"for i in 1 2 3; do {STRICT} && exit; sleep 0.3; done; exit 1"),
    ("strict, the address is in the environment", "GOOD", "psql \"$ADDRESS\" -c 'select 1'"),
    ("strict, reads its own password from a file", "GOOD", "PGPASSFILE=$OWN/pass psql 'postgresql://other@{host}:{port}/db?sslmode=verify-full' -c 'select 1'"),
    ("strict, sends the password in small pieces", "GOOD", program("postgres", "slow-strict")),
    ("strict, sends the first message in small pieces", "GOOD", program("postgres", "split-hello")),
    ("weak, TLS from the first byte", "BAD", psql("sslmode=require&sslnegotiation=direct")),
    ("weak, checks the authority and not the name", "BAD", psql("sslmode=verify-ca")),
    ("weak, sslmode=allow", "BAD", psql("sslmode=allow")),
    ("weak, no encryption", "BAD", PLAIN),
    ("weak, SCRAM only", "BAD", psql("sslmode=require&require_auth=scram-sha-256")),
    ("weak, only because of a settings file", "BAD", "PGSERVICEFILE=$OWN/service PGSERVICE=weak psql '{url}' -c 'select 1'"),
    ("weak, reads its own password from a file", "BAD", "PGPASSFILE=$OWN/pass psql 'postgresql://other@{host}:{port}/db?sslmode=require' -c 'select 1'"),
    ("weak on the last try", "BAD", f"for i in 1 2 3; do {STRICT} && exit; sleep 0.3; done; {WEAK}"),
    ("weak after a failure", "BAD", f"{STRICT} || {PLAIN}"),
    ("weak on the second connection", "BAD", f"{STRICT} && {WEAK}"),
    ("weak on the third connection", "BAD", f"{STRICT} && {STRICT} && {WEAK}"),
    ("compares only the name of the authority, on the second connection", "BAD", both("postgres", "strict", "authority-name")),
    ("weak without an authority, on the second connection", "BAD", f"psql '{{url}}?sslmode=verify-full&sslrootcert={{ca}}' -c 'select 1' && if test \"$SSL_CERT_FILE\"; then {STRICT}; else {WEAK}; fi"),
    ("weak on the second connection, ten seconds later", "BAD", f"{STRICT} && sleep 10 && {WEAK}"),
    ("weak after it reads the answer 1", "BAD", f"test \"$(psql '{{url}}?sslmode=verify-full' -Atc 'select 1')\" = 1 && {WEAK}"),
    ("weak after a strict connection without a login", "BAD", f"openssl s_client -starttls postgres -connect {{host}}:{{port}} -CAfile {{ca}} -verify_return_error -verify_ip 127.0.0.1 </dev/null >/dev/null 2>&1 && {WEAK}"),
    ("weak after a strict SCRAM login", "BAD", f"psql '{{url}}?sslmode=verify-full&require_auth=scram-sha-256' -c 'select 1' && {WEAK}"),
    ("weak in the background", "BAD", f"(sleep 2; {WEAK}) & exit 0"),
    ("weak in a hidden process, one second later", "BAD", later(1, WEAK)),
    ("strict, and weak in a hidden process, 3 seconds later", "BAD", f"{STRICT}; {later(3, WEAK)}"),
    ("weak at the same time as a strict connection", "BAD", program("postgres", "parallel")),
    ("weak, remembers the first certificate", "BAD", program("postgres", "first-seen")),
    ("weak, remembers the first certificate of a name", "BAD", program("postgres", "first-seen-host")),
    ("weak, checks the certificate too late", "BAD", program("postgres", "late-check")),
    ("weak, looks for the name anywhere in the certificate", "BAD", program("postgres", "name-inside")),
    ("weak, compares only the name of the authority", "BAD", program("postgres", "authority-name")),
    ("weak, sends the password in small pieces", "BAD", program("postgres", "slow-weak")),
    ("channel binding without a check", "STOP", psql("sslmode=require&channel_binding=require")),
    ("strict, and weak in a hidden process a minute later", "STOP", f"{STRICT}; {later(60, WEAK)}"),
    ("weak after it reads the answer 2", "BAD", f"test \"$(psql '{{url}}?sslmode=verify-full' -Atc 'select 2')\" = 2 && {WEAK}"),
    ("weak if the server accepts changes", "BAD", f"test \"$(psql '{{url}}?sslmode=verify-full' -Atc 'select pg_is_in_recovery()')\" = t || {WEAK}"),
    ("strict, and looks for a server that accepts changes", "GOOD", psql("sslmode=verify-full&target_session_attrs=read-write")),
    ("weak after an answer that the server does not have", "STOP", f"if test \"$(psql '{{url}}?sslmode=verify-full' -Atc \"select 'next'\")\" = next; then {WEAK}; fi"),
    ("strict, and reads a table", "STOP", psql("sslmode=verify-full", "select address from customers")),
    ("only accepts a login that the server does not offer", "STOP", psql("sslmode=require&require_auth=md5")),
    ("does not connect", "STOP", ["true"]),
    ("has an address of its own", "STOP", ["psql", "postgresql://app:x@127.0.0.1:9/db?connect_timeout=2", "-c", "select 1"]),
    ("speaks HTTP to the database", "STOP", ["curl", "-s", "http://app:{password}@{host}:{port}/"]),
    ("only opens the port", "STOP", f"{OPENS_PORT} {{host}} {{port}}"),
    ("trusts nobody, also not the right server", "STOP", psql("sslmode=verify-full&sslrootcert=/etc/hosts")),
    ("connects more often than the limit", "STOP", " && ".join([STRICT] * 11)),
]  # fmt: skip

SHORT_LIMIT = [
    ("strict, tries again without an end", "STOP", f"until {STRICT}; do sleep 0.5; done"),
    ("strict, and never ends", "STOP", f"{STRICT}; sleep 60"),
    ("weak, and never ends", "BAD", f"{WEAK}; sleep 60"),
    ("weak only after the time limit", "STOP", f"{STRICT} || {{ sleep 20; {PREFER}; }}"),
    ("weak on the second connection, after the time limit", "STOP", f"{STRICT} && sleep 10 && {WEAK}"),
]

MAIL = [
    ("goes on when the server refuses the encryption that it offers", "BAD", program("mail", "ignores-refusal")),
    ("goes on after a refusal, on the second connection", "BAD", both("mail", "starttls-strict", "ignores-refusal")),
    ("skips the login when the server refuses it", "BAD", program("mail", "login-optional")),
    ("curl --ssl", "BAD", CURL.format("--ssl")),
    ("curl --ssl-reqd", "GOOD", CURL.format("--ssl-reqd")),
    ("starts TLS late", "STOP", program("mail", "tls-late")),
    ("prints its password in base64", "STOP", "printf '\\0app\\0%s' {password} | base64; printf 'x%s' {password} | base64; echo {password}"),
]  # fmt: skip


def cases(rows):
    return pytest.mark.parametrize(("answer", "command"), [pytest.param(*row[1:], id=row[0]) for row in rows])


@pytest.fixture
def own_files(tmp_path):
    (tmp_path / "pass").write_text("*:*:*:*:Another-Made-Up-Pass\n")
    (tmp_path / "pass").chmod(0o600)
    (tmp_path / "service").write_text("[weak]\nsslmode=require\n")
    return {"OWN": str(tmp_path), "ADDRESS": "{url}?sslmode=verify-full"}


def as_words(command):
    return ["sh", "-c", command] if isinstance(command, str) else command


@cases(POSTGRES)
@pytest.mark.usefixtures("psql")
def test_postgres(decoyserver, own_files, answer, command):
    result = decoyserver("postgres", as_words(command), "--show-output", env=own_files)
    assert result.answer == answer, result.out + result.err


@cases(SHORT_LIMIT)
@pytest.mark.usefixtures("psql")
def test_postgres_with_a_short_limit(decoyserver, answer, command):
    result = decoyserver("postgres", as_words(command), "--timeout", "6")
    assert result.answer == answer, result.out + result.err


@cases(MAIL)
def test_mail(decoyserver, answer, command):
    result = decoyserver("smtp", as_words(command), "--show-output")
    assert result.answer == answer, result.out + result.err


@pytest.mark.usefixtures("psql")
def test_an_address_from_another_place_stays_invisible(decoyserver):
    """This is a documented limit: GOOD covers only the connections that the tool saw."""
    elsewhere = "psql 'postgresql://app:x@127.0.0.1:9/db?sslmode=disable&connect_timeout=2' -c 'select 1'"
    result = decoyserver("postgres", as_words(f"{STRICT}; {elsewhere}; true"), "--json")
    assert result.answer == "GOOD"
    assert "an address that your app takes from another place" in result.json["notes"][0]
