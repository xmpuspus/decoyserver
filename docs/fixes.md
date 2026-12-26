# Fixes for each library

Your app must check two things: that a trusted authority signed the certificate, and that the certificate is for the name of your server. The word for it differs from library to library.

I tested each row with decoyserver on 26 December 2026. The [full table](../survey/libraries.txt) shows what each fake server got, and you can [run it again](../survey/README.md). The rows for `psql`, `mysql` and `curl` are in [the tests](../tests).

## Postgres

`sslmode=require` encrypts, but in most libraries it doesn't check who has the other end. The [PostgreSQL manual](https://www.postgresql.org/docs/current/libpq-ssl.html) says so too.

| Library | Gives the password to a fake server | Refuses all three |
|---|---|---|
| `psql`, psycopg, Django | no setting, `sslmode=require` | `sslmode=verify-full`, `sslrootcert=FILE` |
| SQLAlchemy with psycopg2 | `sslmode=require` | `sslmode=verify-full`, `sslrootcert=FILE` |
| SQLAlchemy with asyncpg | `ssl="require"` | `ssl="verify-full"` |
| Go: pgx, lib/pq | no setting, `sslmode=require` | `sslmode=verify-full`, `sslrootcert=FILE` |
| Java: pgJDBC | no setting, `sslmode=require` | `sslmode=verify-full`, `sslrootcert=FILE` |
| Rails | no setting, `sslmode: require` | `sslmode: verify-full`, `sslrootcert: FILE` |
| Laravel | no setting, `DB_SSLMODE=require` | `DB_SSLMODE=verify-full` |
| Node.js: postgres.js, Drizzle | `sslmode=require` | `sslmode=verify-full` |
| Node.js: `pg`, Prisma Client | `sslmode=require` with `uselibpqcompat=true` | `sslmode=verify-full` |
| Prisma command line | `sslmode=require` | `sslmode=require&sslaccept=strict&sslcert=FILE` |

`FILE` holds the authority of your server. Your database provider has it for download. If a public authority signed the certificate, `sslrootcert=system` works with libpq 16 or newer.

**Node.js with `pg` 8.** Today, `sslmode=require` checks the server. The next major version, `pg` 9, [will not](https://github.com/brianc/node-postgres/blob/master/packages/pg-connection-string/index.js). Write `sslmode=verify-full` now, and the upgrade doesn't change your app.

**`sslmode=verify-ca`** checks the authority and not the name. That is enough only if the authority makes certificates for your server and for nobody else.

## MySQL

| Library | Gives the password to a fake server | Refuses all three |
|---|---|---|
| `mysql` command | no setting, `--ssl-mode=REQUIRED`, `VERIFY_CA` | `--ssl-mode=VERIFY_IDENTITY --ssl-ca=FILE` |
| Django with PyMySQL | `"ssl": {"ssl": True}` | `"ssl_ca": FILE, "ssl_verify_identity": True` |
| SQLAlchemy with MySQL Connector | no setting | `ssl_ca=FILE, ssl_verify_identity=True` |
| Node.js: mysql2, Knex | `ssl: {}` | `ssl: { ca, verifyIdentity: true }` |
| Go: go-sql-driver | `tls=preferred` | `tls=true` |
| Java: MySQL Connector/J | no setting, `sslMode=REQUIRED` | `sslMode=VERIFY_IDENTITY` |
| Java: MariaDB Connector/J | `sslMode=trust` | see below |
| Rails with mysql2 | `ssl_mode: :required` | `ssl_mode: :verify_identity, sslca: FILE` |
| Rails with trilogy | `ssl: true` | not tested |
| PHP: mysqli | `MYSQLI_CLIENT_SSL` | also `MYSQLI_OPT_SSL_VERIFY_SERVER_CERT` and `mysqli_ssl_set` with `FILE` |
| Laravel | not tested | `MYSQL_ATTR_SSL_CA=FILE` |

**Rails with mysql2.** With `ssl_mode: :required`, the gem can send the password in plain text if the server doesn't offer encryption. It did in the Debian image `ruby:3.4`. It depends on how your system built the client library, and [an open pull request](https://github.com/brianmario/mysql2/pull/1615) explains it.

**MariaDB Connector/J with `sslMode=verify-full`** doesn't send the password. But it gives a fake server with a self-signed certificate a login answer, and a thief can use that to guess a weak password. I didn't find a setting that stops it.

## Mail

Many mail libraries encrypt only if the server offers it. A fake server doesn't offer it, and then the password goes out in plain text.

| Library | Gives the password to a fake server | Refuses all three |
|---|---|---|
| Python: smtplib | `starttls()` | `starttls(context=ssl.create_default_context())` |
| Django | | `EMAIL_USE_TLS = True` or `EMAIL_USE_SSL = True` |
| Flask-Mail | `MAIL_USE_TLS = True` | not tested |
| Nodemailer | `secure: false` | `secure: false, requireTLS: true` |
| Spring | `mail.smtp.starttls.enable=true` | also `mail.smtp.starttls.required=true` |
| Rails | no setting | `enable_starttls: true` |
| Laravel | no setting | `require_tls` set to `true` in `config/mail.php` |
| Go: go-mail | | no setting |
| `curl` | `--ssl` | `--ssl-reqd` |
