"""The real `mysql` program 8.4, in a container. Run it with `pytest -m docker`."""

import sys

import pytest

pytestmark = pytest.mark.docker

LOGIN = "mysql --connect-timeout=9 -h {host} -P {port} -u {user} -p{password}"
FULL = f"{LOGIN} --ssl-mode=VERIFY_IDENTITY --ssl-ca=/ca.pem -e 'select 1'"
REQUIRED = f"{LOGIN} --ssl-mode=REQUIRED -e 'select 1'"
OFF = f"{LOGIN} --ssl-mode=DISABLED"

# Docker Desktop gives this computer a name of its own. On Linux, a container can share its network.
ON_A_MAC = sys.platform == "darwin"
NETWORK = [] if ON_A_MAC else ["--network", "host"]
HOST = "host.docker.internal" if ON_A_MAC else "127.0.0.1"


@pytest.mark.parametrize(
    ("answer", "command"),
    [
        pytest.param("GOOD", FULL, id="strict"),
        pytest.param("GOOD", f"{FULL} && {FULL}", id="strict, twice"),
        pytest.param("BAD", REQUIRED, id="encrypts, and does not check"),
        pytest.param("BAD", FULL.replace("VERIFY_IDENTITY", "VERIFY_CA"), id="does not check the name"),
        pytest.param("BAD", f"{FULL} && {REQUIRED}", id="strict, and then weak"),
        pytest.param("BAD", f"{FULL} || {OFF} -e 'select 1'", id="no encryption after a failure"),
        pytest.param("BAD", f"{OFF} --get-server-public-key -e 'select 1'", id="asks the server for a key"),
        pytest.param("BAD", f"{OFF} -e 'select 1'", id="no encryption, and keeps the password"),
        pytest.param("STOP", FULL.replace("/ca.pem", "/etc/hosts"), id="a wrong file for the authority"),
    ],
)
def test_mysql(wrongserver, answer, command):
    container = ["docker", "run", "--rm", "--init", *NETWORK, "-v", "{ca}:/ca.pem:ro", "--entrypoint", "sh"]
    result = wrongserver("mysql", [*container, "mysql:8.4", "-c", command], "--host", HOST, "--show-output")
    assert result.answer == answer, result.out + result.err
