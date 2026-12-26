"""The right answer for small programs whose behavior is known. They need only Python and openssl."""

import pytest
from conftest import program


@pytest.mark.parametrize(
    ("protocol", "case", "answer"),
    [
        ("postgres", "strict", "GOOD"),
        ("postgres", "weak", "BAD"),
        ("postgres", "plain", "BAD"),
        ("mysql", "strict", "GOOD"),
        ("mysql", "weak", "BAD"),
        ("mysql", "asks-key", "BAD"),
        ("mail", "starttls-strict", "GOOD"),
        ("mail", "starttls-unchecked", "BAD"),
        ("mail", "if-offered", "BAD"),
        ("mail", "no-login", "BAD"),
        ("mail", "tls-strict", "GOOD"),
        ("mail", "tls-unchecked", "BAD"),
        # A mail starts with the sender and the receiver. Only the text after them is the mail.
        ("mail", "asks-in-plain-text", "STOP"),
        ("mail", "asks-in-plain-text-with-recipient", "STOP"),
        ("postgres", "self-signed-fine", "BAD"),
    ],
)
def test_known_programs(decoyserver, protocol, case, answer):
    result = decoyserver("smtp" if protocol == "mail" else protocol, program(protocol, case))
    assert result.answer == answer, result.out + result.err


@pytest.mark.parametrize(
    ("question", "answer"),
    [
        ("select 2", "GOOD"),
        ("show search_path", "GOOD"),
        ("select oid from pg_type", "GOOD"),
        ("select next_server()", "STOP"),
        ("begin; select 2", "STOP"),
        ("select address from pg_customer_accounts", "STOP"),
    ],
)
def test_a_question_that_needs_real_data_is_a_stop(decoyserver, question, answer):
    """The answer can hold the address of another server, and the tool does not have that answer."""
    result = decoyserver("postgres", [*program("postgres", "strict"), question], "--json")
    assert result.answer == answer, result.out + result.err
    assert ("data that I don't have" in result.json["reason"]) == (answer == "STOP")
    asked_server = any("settings or system tables" in note for note in result.json["notes"])
    assert asked_server == (question in ("show search_path", "select oid from pg_type"))


def test_each_server_gets_its_own_row(decoyserver):
    servers = decoyserver("postgres", program("postgres", "weak"), "--json").json["servers"]
    assert {name: row["reached"] for name, row in servers.items()} == {
        "right": "password",
        "self-signed": "password",
        "other-name": "password",
        "no-encryption": "hung-up",
    }


def test_plain_text_is_visible_in_the_report(decoyserver):
    result = decoyserver("postgres", program("postgres", "plain"))
    assert "SENT THE PASSWORD, in plain text" in result.out


def test_a_login_answer_without_the_password_is_bad(decoyserver):
    """The program hides its password from the fake server, but its login answer can be used."""
    result = decoyserver("mysql", program("mysql", "refuses"), "--json")
    assert result.answer == "BAD"
    assert result.json["servers"]["no-encryption"]["reached"] == "login-answer"
    assert not any("is not the made-up one" in note for note in result.json["notes"])


def test_the_report_tells_about_a_real_password_that_is_locked(decoyserver):
    """The fake server can't read it, but the login answer before it is not made from the made-up password."""
    command = [word.replace("{password}", "My-Real-One") for word in program("mysql", "asks-key")]
    result = decoyserver("mysql", command, "--json")
    assert result.json["servers"]["no-encryption"]["reached"] == "password"
    assert any("is not the made-up one" in note for note in result.json["notes"])


def test_the_port_rule_of_a_mail_program_changes_the_answer(decoyserver):
    """With a random port, this program looks weak. Its real port is what counts."""
    assert decoyserver("smtp", program("mail", "by-port")).answer == "BAD"


def test_a_fixed_port_reaches_the_command(decoyserver, unused_port):
    result = decoyserver("postgres", program("postgres", "strict"), "--port", str(unused_port))
    assert result.answer == "GOOD", result.out + result.err


def test_another_name_for_this_computer(decoyserver):
    result = decoyserver("postgres", program("postgres", "strict"), "--host", "localhost")
    assert result.answer == "GOOD", result.out + result.err


@pytest.fixture
def unused_port():
    import socket

    with socket.create_server(("127.0.0.1", 0)) as door:
        return door.getsockname()[1]
