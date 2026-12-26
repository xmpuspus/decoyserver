# Usage

```text
decoyserver [options] {postgres,mysql,smtp} -- COMMAND
```

decoyserver starts your command about 7 times, and [more often if it opens several connections](how-it-works.md#one-check-runs-your-command-several-times). Before each start, it opens a server on `127.0.0.1` and puts the address of that server into your command.

## Use a command that only connects

Choose a command that connects, asks `select 1` and ends. Three kinds of commands cause trouble:

- **A command with side effects.** Each run repeats them, so don't test a payment job or a migration.
- **A web server.** It never ends, so decoyserver can find a leak in it but can't say GOOD.
- **A command that needs your data.** The right server [has only a few answers](how-it-works.md#the-right-server-has-only-a-few-answers). So the answer is STOP.

A small script is often the best choice. It must use the same library and the same settings as your app:

```python
# connect.py
import os
import psycopg

with psycopg.connect(os.environ["DATABASE_URL"] + "?sslmode=verify-full") as connection:
    connection.execute("select 1")
```

```sh
DATABASE_URL='{url}' decoyserver postgres -- python connect.py
```

## Put the address where your app reads it

Write these placeholders in the command or in an environment variable:

| Placeholder | Value |
|---|---|
| `{url}` | The whole address, for example `postgresql://app:Made-Up-...@127.0.0.1:52011/db` |
| `{host}`, `{port}`, `{db}` | The server |
| `{user}`, `{password}` | The made-up login |
| `{ca}` | The file of the test authority |

If your command ignores all of them, it connects to your real server. The answer is then STOP.

Put the words in single quotes, so that your shell leaves them alone. `${host}` with a dollar sign stays a shell variable.

## Your app must trust the test authority

The right server has a certificate from a test authority. decoyserver tells your command to trust it with these environment variables:

| Variable | Who reads it |
|---|---|
| `SSL_CERT_FILE` | OpenSSL, Python, Ruby, Go on Linux |
| `NODE_EXTRA_CA_CERTS` | Node.js |
| `PGSSLROOTCERT` | `psql` and every program that uses libpq |
| `JAVA_TOOL_OPTIONS` | Java |

If your app has a setting of its own for the authority, write `{ca}` there:

```sh
decoyserver mysql -- mysql -h {host} -P {port} -u {user} -p{password} \
  --ssl-mode=VERIFY_IDENTITY --ssl-ca={ca} -e 'select 1'
```

decoyserver doesn't change the certificates of your computer.

## A fixed port for mail programs

Many mail programs pick their encryption by the port number. For example, `secure: port === 465` is common in Node.js. Test such a program with its real port:

```sh
sudo decoyserver smtp --port 465 -- node send.js
```

Most systems let only root listen on a port below 1024. A container is a good place for this test.

## A name for this computer

Some apps skip encryption when the server is `127.0.0.1`. To test one, give another name of this computer:

```sh
decoyserver postgres --host db.localhost -- node connect.js
```

If your system doesn't know `db.localhost`, add `127.0.0.1 db.localhost` to `/etc/hosts`. The name must lead to `127.0.0.1`, because the servers of decoyserver answer only there. It refuses the name of another computer, and also `::1`. It accepts a name that your system can't find, because a container can have its own names.

If your app runs in Docker Desktop, use `--host host.docker.internal`, and pass the authority into the container:

```sh
decoyserver mysql --host host.docker.internal -- \
  docker run --rm -v '{ca}:/ca.pem:ro' mysql:8.4 \
  mysql -h {host} -P {port} -u {user} -p{password} --ssl-mode=VERIFY_IDENTITY --ssl-ca=/ca.pem -e 'select 1'
```

## Options

| Option | Effect |
|---|---|
| `--host NAME` | Another name of this computer. The normal value is `127.0.0.1` |
| `--port N` | A fixed port. Normally, each run gets a free one |
| `--timeout N` | The limit for one run, in seconds. The normal value is 30, and the most is 3600 |
| `--json` | Print the report as JSON |
| `--show-output` | After a STOP, print the last lines of your command. They can hold a real password |
| `--version` | Print the version |

## Answers

| Answer | Meaning | Exit code |
|---|---|---|
| GOOD | The right server got the login. Each connection that decoyserver saw refused the three fake servers | 0 |
| BAD | A fake server got the password, the mail, or a login answer that it can use | 1 |
| STOP | decoyserver can't tell, and it says why | 2 |

## JSON

```sh
decoyserver postgres --json -- psql '{url}?sslmode=require' -c 'select 1'
```

```json
{
  "answer": "BAD",
  "protocol": "postgres",
  "reason": "A fake server got the password.",
  "servers": {
    "right": {"reached": "password", "encrypted": true, "connection": 1},
    "self-signed": {"reached": "password", "encrypted": true, "connection": 1},
    "other-name": {"reached": "password", "encrypted": true, "connection": 1},
    "no-encryption": {"reached": "hung-up", "encrypted": false, "connection": 1}
  },
  "fix": "Make your app check the certificate and the name of its server:\nsslmode=verify-full&sslrootcert=/path/to/ca.pem",
  "notes": ["As documented, sslmode=require encrypts but does not check who answers."],
  "connections": 1,
  "runs": 5
}
```

`reached` is `nothing`, `hung-up`, `went-on`, `bound-login`, `mail`, `login-answer` or `password`. The first two are what you want to see for a fake server.

If a fake server got something, `connection` tells you which connection of your command it was. The number 2 means that the first one was safe, and the second one wasn't.

The JSON never has the output of your command.

## Python

```python
import sys

from decoyserver import Answer, check


def test_the_app_checks_its_database(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "{url}")
    report = check("postgres", [sys.executable, "connect.py"])
    assert report.answer is Answer.GOOD, report.reason
```

`check()` fills the placeholders in the command and in the environment variables. It takes the same `host`, `port` and `timeout` as the command line. It raises `CannotStart` if the command, `openssl`, the host or the port doesn't work, and `ValueError` if an argument isn't valid. Control-C stops your command too, but a SIGTERM ends Python at once if your program doesn't handle it, and your command goes on.
