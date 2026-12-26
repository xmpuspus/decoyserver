# Run it in CI

A library upgrade can change what your settings mean. A test in CI finds that on the day it happens.

## GitHub Actions

```yaml
name: database login
on: [pull_request]

permissions:
  contents: read

jobs:
  decoyserver:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
      - run: npm ci
      - run: pipx run decoyserver==0.1.0 postgres -- node connect.js
        env:
          DATABASE_URL: "{url}?sslmode=verify-full"
```

The step fails for BAD and for STOP. A strict command with one connection takes about 10 seconds for Postgres and MySQL, and about 25 seconds for mail.

## GitLab

```yaml
database login:
  image: python:3.13
  script:
    - pip install decoyserver==0.1.0 -r requirements.txt
    - DATABASE_URL='{url}' decoyserver postgres -- python connect.py
```

## pytest

```python
import sys

from decoyserver import Answer, check


def test_the_app_checks_its_database(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "{url}")
    report = check("postgres", [sys.executable, "connect.py"])
    assert report.answer is Answer.GOOD, report.reason
```

## Keep these three things in mind

- Pin the version, as in the examples. A new version can find more, and then your build fails without a change of yours.
- Give the job no real database password. The test doesn't need one.
- The image needs the program `openssl`. The images `python:3.13` and `ubuntu-latest` have it.
