# Contributing

Reports of wrong answers help the most. Please give the command, the answer and your system. For a wrong GOOD, read [SECURITY.md](SECURITY.md) first.

## Set up and test

```sh
uv sync
uv run pytest -n 8             # under a minute, needs only Python and openssl
uv run pytest -n 8 -m tricks   # about two minutes, needs psql 17 or newer
uv run pytest -n 4 -m docker   # the real mysql program, needs Docker
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

`-n 8` runs the tests side by side. They mostly wait, so that's safe on a small computer.

## Where things are

| File | Job |
|---|---|
| `src/wrongserver/protocols/` | One small server for each protocol |
| `src/wrongserver/conversation.py` | One connection, and how far it went |
| `src/wrongserver/runner.py` | Starts your command one time and collects its connections |
| `src/wrongserver/check.py` | Decides which server comes next |
| `src/wrongserver/verdict.py` | Turns the runs into GOOD, BAD or STOP |
| `src/wrongserver/certificates.py` | Makes the test certificates |
| `src/wrongserver/cli.py` | Options and output |
| `tests/test_tricks.py` | Programs that try to fool wrongserver |
| `survey/` | The test of popular apps and libraries |

## Rules for a change

- A change of an answer needs a test that fails without it. Put a program that fools wrongserver into `tests/test_tricks.py`.
- When wrongserver can't tell, it must say STOP. It must never guess GOOD.
- It must not contact another computer, and it must not pass a login on.
- It must work without other packages.

## Add a protocol

1. Write `src/wrongserver/protocols/NAME.py` with a function `speak(talk)`.
2. Call `talk.start_tls()` when the client asks for encryption, and `talk.reach(...)` at each step of the login.
3. Add it to `PROTOCOLS` in `src/wrongserver/protocols/__init__.py`, and add its fix to `FIXES` in `verdict.py`.
4. Add a small client with good and bad settings to `tests/programs/`, and its answers to `tests/test_answers.py`.

## Make a release

1. Change `__version__` in `src/wrongserver/__init__.py`, the top of `CHANGELOG.md`, and the version in `docs/ci.md`. A test compares them.
2. After the merge, make a GitHub release with the tag `vX.Y.Z`. The release job builds the package, tests it, and sends it to PyPI.
