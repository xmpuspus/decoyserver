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
    ],
)
def test_known_programs(decoyserver, protocol, case, answer):
    result = decoyserver("smtp" if protocol == "mail" else protocol, program(protocol, case))
    assert result.answer == answer, result.out + result.err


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
