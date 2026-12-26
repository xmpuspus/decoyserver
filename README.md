# decoyserver

[![PyPI](https://img.shields.io/pypi/v/decoyserver)](https://pypi.org/project/decoyserver/)
[![Tests](https://github.com/xmpuspus/decoyserver/actions/workflows/test.yml/badge.svg)](https://github.com/xmpuspus/decoyserver/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-14263D)](https://github.com/xmpuspus/decoyserver/blob/main/LICENSE)

**Find out if your app gives its database or mail password to a fake server.**

Encryption hides the password on its way. It doesn't tell your app who is at the other end. If your app doesn't check, a fake server can simply ask for the password and get it.

decoyserver plays that fake server on your own computer. It runs your command with a made-up password, and shows you who got it.

![decoyserver tests psql two times. The first setting gives the password to two fake servers. The second one, verify-full, gives it to none of them.](https://raw.githubusercontent.com/xmpuspus/decoyserver/main/assets/hero.gif)

```sh
pip install decoyserver
decoyserver postgres -- psql '{url}?sslmode=require' -c 'select 1'
```

It needs Python 3.10 or newer and the program `openssl`. It runs on macOS and Linux, and it doesn't install other packages.

## Eight of nine popular apps gave up their password

I set up nine open-source apps that people host themselves, and gave each one a made-up database password. Then a fake Postgres server took the place of the real one:

| App | Its setting | A fake server got the password |
|---|---|---|
| Grafana | `ssl_mode=require` | Yes |
| Gitea | `SSL_MODE=require` | Yes |
| Miniflux | `sslmode=require` | Yes |
| Metabase | `sslmode=require` | Yes |
| Keycloak | `sslmode=require` | Yes |
| Vaultwarden | `sslmode=require` | Yes |
| Nextcloud installer | none | Yes, in plain text |
| Umami | `sslmode=require` | Yes, at its second connection |
| n8n | `SSL_ENABLED=true` | No |

Umami shows why one test connection isn't enough. Its first connection checks the server. Then it starts another tool to update its tables, and that tool doesn't check.

This isn't a bug in those apps. `require` works as [PostgreSQL documents it](https://www.postgresql.org/docs/current/libpq-ssl.html): it encrypts, and it doesn't check who has the other end. The setting that checks is `verify-full`.

An attacker must still get between your app and its server, for example with a hacked router. [See the raw results, and run the test yourself](https://github.com/xmpuspus/decoyserver/tree/main/survey).

## Test your own app

Put `{url}` where your app reads the address of its server. decoyserver fills it in:

| Your app uses | Command |
|---|---|
| An address in the environment | `DATABASE_URL='{url}' decoyserver postgres -- python connect.py` |
| An address on the command line | `decoyserver postgres -- node connect.js '{url}'` |
| Separate settings | `DB_HOST='{host}' DB_PORT='{port}' DB_PASSWORD='{password}' decoyserver mysql -- php connect.php` |
| A mail server | `decoyserver smtp -- python send.py '{host}' '{port}' '{user}' '{password}'` |

Use a small command that connects, asks `select 1` and ends. decoyserver runs it about 7 times, or more if it opens several connections. So don't use a payment job. If your command ignores the placeholders, it talks to your real server.

[The usage page](https://github.com/xmpuspus/decoyserver/blob/main/docs/usage.md) covers containers, fixed ports, JSON and pytest.

## It says GOOD, BAD or STOP

| Answer | Meaning | Exit code |
|---|---|---|
| GOOD | Your command logged in to the right server and refused three fake ones | 0 |
| BAD | A fake server got the password, the mail, or a login answer that it can use | 1 |
| STOP | decoyserver can't tell, and it says why | 2 |

For BAD, it shows the setting to change. [The fixes page](https://github.com/xmpuspus/decoyserver/blob/main/docs/fixes.md) has the exact words for Django, SQLAlchemy, Rails, Laravel, Prisma, Go, Java, Node.js and more.

## Each fake server finds a different mistake

![Your app connects to four servers in turn. A safe app logs in to the right one and hangs up on the three fakes.](https://raw.githubusercontent.com/xmpuspus/decoyserver/main/assets/how-it-works.svg)

The right server is there as a control. If your app can't log in there, a refusal proves nothing, so the answer is STOP. If a fake server gets the login, the answer is BAD in any case.

Everything stays on `127.0.0.1`. The password and the certificates are new for each check, and they are gone at the end. [Read more about the runs](https://github.com/xmpuspus/decoyserver/blob/main/docs/how-it-works.md).

## An upgrade can turn a safe app into a weak one

The same word means different things in different libraries, and it can change. In Node.js with `pg` 8, `sslmode=require` checks the server. The source of `pg` says that [version 9 will not](https://github.com/brianc/node-postgres/blob/master/packages/pg-connection-string/index.js). I tested both meanings with the same small app:

| `sslmode=require` in `pg` | Answer |
|---|---|
| Today | GOOD |
| The meaning that `pg` 9 will use | BAD |

So keep the test in CI:

```yaml
- run: pipx run decoyserver==0.1.0 postgres -- node connect.js
  env:
    DATABASE_URL: "{url}?sslmode=verify-full"
```

[The CI page](https://github.com/xmpuspus/decoyserver/blob/main/docs/ci.md) has complete examples for GitHub Actions, GitLab and pytest.

## GOOD doesn't mean that your whole app is safe

GOOD covers the connections that decoyserver saw in this command, on this computer. It can't see an address that your app takes from another place, such as a settings file for a read copy. It also doesn't try an expired certificate or a stolen key.

[Read all limits](https://github.com/xmpuspus/decoyserver/blob/main/docs/limits.md) before you rely on a GOOD. If you find a wrong one, [please tell me in private](https://github.com/xmpuspus/decoyserver/blob/main/SECURITY.md).

## Other tools for related jobs

Fake servers are an old idea in security testing. These tools go deeper in other directions:

| Tool | Use it for |
|---|---|
| [postgres-mitm](https://github.com/thusoy/postgres-mitm) | Standing between a Postgres client and a real database |
| [certmitm](https://github.com/aapooksman/certmitm) | Finding devices and apps on a network that accept bad certificates |
| [qsslcaudit](https://github.com/gremwell/qsslcaudit) | Testing one TLS client with many bad certificates |
| [testssl.sh](https://github.com/testssl/testssl.sh) | Testing the settings of a server |
| [badssl.com](https://badssl.com) | Testing a browser or a web client |

## Contributing

A program that fools decoyserver is the most useful thing you can send. [Start here](https://github.com/xmpuspus/decoyserver/blob/main/CONTRIBUTING.md).

[MIT license](https://github.com/xmpuspus/decoyserver/blob/main/LICENSE)
