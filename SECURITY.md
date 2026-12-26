# Security

The worst fault in this project is a wrong GOOD. That is when decoyserver says GOOD, but a connection that it saw gives the password to one of the three fake servers.

If you find one, report it in private. Use **Report a vulnerability** on the [Security tab](https://github.com/xmpuspus/decoyserver/security). Send the command, the answer, your system, and the versions of the library and of decoyserver.

For a wrong BAD or a wrong STOP, open a normal issue. The [known limits](docs/limits.md) are not faults.

## What decoyserver does on your computer

- It runs the command that you give, with your rights, [several times](docs/how-it-works.md#one-check-runs-your-command-several-times).
- It listens on `127.0.0.1` only. Another computer can't connect to it.
- It never connects to another computer. If you give a `--host` that belongs to one, it refuses.
- It makes a new password, a new authority and new certificates for each check.
- They are in a temporary folder that only you can read. The folder goes away at the end.
- It doesn't add the test authority to your system. It passes it to your command in environment variables.
- It doesn't store or print what arrives. It only notes if the made-up password was in it.
- If your command uses a real password of its own, that password goes to decoyserver on your computer. The report says so. There is one exception. A MySQL program can lock its password with a key, and decoyserver doesn't open the lock. Then it can only compare the login answer that came before. If the program didn't send one, the report doesn't tell you.
- It reads the list of your processes to find a child of your command that still runs.
- It doesn't send reports, and it doesn't look for updates.

## Which versions get fixes

The newest version only.
