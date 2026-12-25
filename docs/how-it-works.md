# How it works

wrongserver has its own small Postgres, MySQL and mail servers. Your command talks to one of them in each run, and wrongserver writes down how far the login goes.

![Your app connects to four servers in turn. Only the right server must get the password.](../assets/how-it-works.svg)

## Your command meets four servers

| Server | What it shows your app | A safe app |
|---|---|---|
| Right server | A certificate for the right name, from an authority that your app trusts | logs in |
| Self-signed certificate | A certificate that the server made for itself | hangs up |
| Certificate for another name | A real certificate from the trusted authority, for another server | hangs up |
| No encryption | Says that it can't encrypt | hangs up |

The right server is the control. If your app can't log in there, the three fakes prove nothing, and the answer is STOP.

## One check has up to 40 runs

1. wrongserver makes an authority, a password and four certificates. All of them are new for each check.
2. The self-signed server goes first, because some programs remember the first certificate that they see.
3. The right server goes second. wrongserver counts the connections of your command.
4. Each fake server takes the first connection of your command.
5. If your command opens more connections, the fakes take the second one, then the third one. The right server takes those before it.

Some fakes get another turn after your command gets the test authority, because some programs connect only when they have one.

That is why a simple command runs about 6 times, and a pool of 10 connections about 35 times.

## It asks for the password as an attacker does

- **Postgres.** The fake server asks for the plain password. If your app refuses, it asks for SCRAM, and then for SCRAM with channel binding.
- **MySQL.** The fake server asks for the whole password, as a real server does. Without encryption, some programs lock the password with a key from the server. The fake server gives its own key.
- **Mail.** The fake server doesn't offer encryption, or it offers it and then refuses it.

wrongserver doesn't pass a login on to a real server. It stops when the login arrives.

## A login answer without the password is BAD too

Some logins don't send the password. They send an answer that the app makes from it. A thief can use that answer to test many guesses for a weak password.

Without channel binding, a thief with a connection to your real server can also pass the answer on and log in. So this is BAD.

With channel binding, the answer works for one certificate only, and nobody can pass it on. This is a STOP, because wrongserver can't see if your password is strong.

## It looks for connections that come late

A program can end and leave a child behind that connects a moment later. So wrongserver does three things:

- It waits one second after your command ends.
- It stops everything that your command started.
- It looks for the made-up password in the list of processes. If a process still has it, the answer is STOP.
