# How it works

decoyserver has its own small Postgres, MySQL and mail servers. Your command talks to one of them in each run, and decoyserver writes down how far the login goes.

![Your app connects to four servers in turn. Only the right server must get the password.](../assets/how-it-works.svg)

## Your command meets four servers

| Server | What it shows your app | A safe app |
|---|---|---|
| Right server | A certificate for the right name, from an authority that your app trusts | logs in |
| Self-signed certificate | A certificate that the server made for itself | hangs up |
| Certificate for another name | A real certificate from the trusted authority, for another server | hangs up |
| No encryption | Says that it can't encrypt | hangs up |

The right server is the control. If your app can't log in there, a refusal proves nothing, so the answer is STOP. If a fake server gets the login, the answer is BAD in any case.

## One check runs your command several times

1. decoyserver makes an authority, a password and four certificates. All of them are new for each check.
2. The self-signed server goes first, because some programs remember the first certificate that they see.
3. The right server goes second. decoyserver counts the connections of your command.
4. Each fake server takes the first connection of your command.
5. If your command opens more connections, the fakes take the second one, then the third one. The right server takes those before it.

Some fakes get another turn after your command gets the test authority, because some programs connect only when they have one.

So a strict command with one connection runs 7 times, or 8 times for mail. Each further connection adds about 6 runs. If your app refuses the plain password, decoyserver tries other logins, and that adds more runs.

## It asks for the password as an attacker does

- **Postgres.** The fake server asks for the plain password. If your app refuses, it asks for SCRAM, and then for SCRAM with channel binding.
- **MySQL.** The fake server asks for the whole password, as a real server does. Without encryption, some programs lock the password with a key from the server. The fake server gives its own key.
- **Mail.** The fake server doesn't offer encryption, or it offers it and then refuses it. A mail without a login counts when its text arrives. If your app sends only the sender or the receiver, or an empty mail, the answer is STOP.

decoyserver doesn't pass a login on to a real server. It stops when the login arrives.

## A login answer without the password is BAD too

Some logins don't send the password. They send an answer that the app makes from it. A thief can use that answer to test many guesses for a weak password. The first message of such a login doesn't count, because it has only a name and a random text.

Without channel binding, a thief with a connection to your real server can also pass the answer on and log in. So this is BAD.

With channel binding, the answer works for one certificate only, and nobody can pass it on. This is a STOP, because decoyserver can't see if your password is strong.

## The right server has only a few answers

Your command can ask something after its login, and connect to another server because of the answer. The right server doesn't have your data, so decoyserver sorts the questions:

- **Questions with a true answer.** These are `select 1`, `select 1+1`, the version, and whether the server accepts changes.
- **Questions about the server itself.** Many libraries read settings and system tables at the start. The answer can be GOOD, with a note.
- **All other questions.** Your tables, your functions, and a setting that your command changed before are examples. The answer is STOP, because a real answer can lead to another connection.

## It looks for connections that come late

A program can end and leave a child behind that connects a moment later. So decoyserver does three things:

- It waits one second after your command ends.
- It stops your command and the programs that run with it. A service that leaves this group goes on.
- It looks for the made-up password in the list of processes. If it finds one or can't read the list, the answer is STOP. On Linux, it looks up to five times. If a new process of your user still hides its files, the answer is STOP too.

On macOS, that list doesn't show everything, so [decoyserver can miss a service](limits.md#connections-that-decoyserver-didnt-see).
