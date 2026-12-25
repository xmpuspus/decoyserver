# Changelog

## 0.1.0

The first release.

- `wrongserver postgres`, `wrongserver mysql` and `wrongserver smtp` test a command against the right server and three fake ones.
- `--json` prints the report for a program, and `wrongserver.check()` returns it in Python.
- `--port` tests a program that picks its encryption by the port number.
- `--host` tests a program that checks less at `127.0.0.1`. It refuses the name of another computer.
