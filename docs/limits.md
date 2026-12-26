# What GOOD does not cover

GOOD means that the right server got the login. It also means that each connection that decoyserver saw refused three fake servers. These cases stay open.

## Connections that decoyserver didn't see

- **An address from another place.** Your app can take the address of a read copy from a settings file. That connection stays invisible.
- **Another port.** A mail program can be strict on port 465 and weak on port 587. Test each port with `--port`.
- **Another command, computer or library version.** The same setting can mean something else there.
- **A step that needs a real setting.** The right server has only a few settings. Its system tables are empty. So a later step may not run. The report has a note about such a question.
- **A service in the background.** Your command can start a service that connects after the test. The tool can miss it, above all on macOS.
- **A remembered certificate.** Some programs trust the first certificate that they see, as `ssh` does. The tool finds that only at the first connection.

## Attacks that decoyserver doesn't try

- An expired or revoked certificate.
- A valid certificate for the real name of your server, for example after a thief got into its DNS.
- A faulty TLS message, or an old version of TLS.
- A stolen private key.

## Safe programs that get BAD or STOP

- **`verify-ca` with an authority of your own.** The fake server needs a certificate from that authority. If it makes certificates for one server only, the check is strong enough. Google Cloud SQL can work this way. decoyserver says BAD and explains it.
- **An app that skips encryption only at `127.0.0.1`.** Test it with [another name](usage.md#a-name-for-this-computer).
- **A mail program that picks its encryption by the port.** Test it with [its real port](usage.md#a-fixed-port-for-mail-programs).
- **A web server.** It never ends, so it can get BAD or STOP, and never GOOD.
- **More than 10 connections.** decoyserver doesn't attack each one, so the answer is STOP. Use a smaller pool for the test.

## A BAD needs an attacker in the right place

The attacker must be between your app and its server, or must change where the name of your server points. Inside one private network, that is hard. With a hosted database or a mail provider across the internet, it is a real risk.

The British cyber security agency described [attackers who changed the settings of routers](https://www.ncsc.gov.uk/news/apt28-exploit-routers-to-enable-dns-hijacking-operations). Logins, also for mail, then went to their servers. I don't know of a public case with a database.

## Servers and systems that it doesn't support

It doesn't support IMAP, SQL Server, MongoDB and Redis. It runs on macOS and Linux. On Windows, use WSL.
