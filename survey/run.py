"""Test popular apps and libraries with decoyserver, and write a table.

python3 survey/run.py apps               nine apps, about 15 minutes
python3 survey/run.py libraries          setups from common guides, about 10 minutes
python3 survey/run.py libraries django   only the rows with this word, without a change of the table

It needs Docker and about 25 GB of space. Each row gets a lab container without a network. The app
shares the loopback of that lab, so nothing can leave this computer.
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date
from pathlib import Path

SURVEY = Path(__file__).resolve().parent
LAB = "decoyserver-survey"
HOST = "server.test"
AT_THE_SAME_TIME = 4
CELL = 20
TRUST = ("SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "PGSSLROOTCERT", "JAVA_TOOL_OPTIONS")
SLOW_START = {"metabase": 90, "keycloak": 90}


@dataclass(frozen=True)
class Row:
    name: str
    setting: str
    protocol: str
    words: str  # What comes after `docker run`: the variables, the image, and its command.
    timeout: int = 45


def variables(**values):
    return " ".join(f"-e '{name}={value}'" for name, value in values.items())


URL = f"postgresql://app:{{password}}@{HOST}:{{port}}/db?sslmode=require"
NEXTCLOUD = (
    "cp -r /usr/src/nextcloud /tmp/nc && cd /tmp/nc && mkdir -p data && php occ maintenance:install "
    f"--database pgsql --database-host {HOST}:{{port}} --database-name db --database-user app "
    "--database-pass {password} --admin-user adm --admin-pass Adm-Made-Up-77"
)
APPS = {
    "grafana": (
        "ssl_mode=require",
        variables(
            GF_DATABASE_TYPE="postgres",
            GF_DATABASE_HOST=f"{HOST}:{{port}}",
            GF_DATABASE_NAME="db",
            GF_DATABASE_USER="app",
            GF_DATABASE_PASSWORD="{password}",
            GF_DATABASE_SSL_MODE="require",
        )
        + " grafana/grafana",
    ),
    "gitea": (
        "SSL_MODE=require",
        variables(
            GITEA__database__DB_TYPE="postgres",
            GITEA__database__HOST=f"{HOST}:{{port}}",
            GITEA__database__NAME="db",
            GITEA__database__USER="app",
            GITEA__database__PASSWD="{password}",
            GITEA__database__SSL_MODE="require",
            GITEA__security__INSTALL_LOCK="true",
        )
        + " gitea/gitea",
    ),
    "miniflux": ("sslmode=require", variables(DATABASE_URL=URL, RUN_MIGRATIONS="1") + " miniflux/miniflux"),
    "metabase": (
        "sslmode=require",
        variables(
            MB_DB_CONNECTION_URI=f"postgres://{HOST}:{{port}}/db?user=app&password={{password}}&sslmode=require",
            MB_CHECK_FOR_UPDATES="false",
        )
        + " metabase/metabase",
    ),
    "keycloak": (
        "sslmode=require",
        variables(
            KC_DB="postgres",
            KC_DB_URL=f"jdbc:postgresql://{HOST}:{{port}}/db?sslmode=require",
            KC_DB_USERNAME="app",
            KC_DB_PASSWORD="{password}",
            KC_HTTP_ENABLED="true",
            KC_HOSTNAME_STRICT="false",
        )
        + " quay.io/keycloak/keycloak start",
    ),
    "vaultwarden": (
        "sslmode=require",
        variables(DATABASE_URL=URL, DB_CONNECTION_RETRIES="1", I_REALLY_WANT_VOLATILE_STORAGE="true")
        + " vaultwarden/server",
    ),
    "nextcloud installer": ("(none)", f"--entrypoint sh -u www-data nextcloud -c '{NEXTCLOUD}'"),
    "n8n": (
        "SSL_ENABLED=true",
        variables(
            DB_TYPE="postgresdb",
            DB_POSTGRESDB_HOST=HOST,
            DB_POSTGRESDB_PORT="{port}",
            DB_POSTGRESDB_DATABASE="db",
            DB_POSTGRESDB_USER="app",
            DB_POSTGRESDB_PASSWORD="{password}",
            DB_POSTGRESDB_SSL_ENABLED="true",
            N8N_DIAGNOSTICS_ENABLED="false",
        )
        + " n8nio/n8n",
    ),
    "umami": (
        "sslmode=require",
        variables(DATABASE_URL=URL, APP_SECRET="x", DISABLE_TELEMETRY="1") + " ghcr.io/umami-software/umami",
    ),
}

LIBRARIES = {
    "python": {
        "django-pg-default": "(none)",
        "django-pg-require": "sslmode=require",
        "sqlalchemy-psycopg2-require": "sslmode=require",
        "sqlalchemy-asyncpg-require": 'ssl="require"',
        "django-mysql-ssl": 'ssl={"ssl": True}',
        "sqlalchemy-mysqlconnector-default": "(none)",
        "django-mail-tls": "EMAIL_USE_TLS=True",
        "django-mail-ssl": "EMAIL_USE_SSL=True",
        "flask-mail-tls": "MAIL_USE_TLS=True",
        "odoo-mail-starttls": "smtp_encryption=starttls",
        "django-pg-fixed": "sslmode=verify-full, sslrootcert",
        "sqlalchemy-psycopg2-fixed": "sslmode=verify-full, sslrootcert",
        "sqlalchemy-asyncpg-fixed": 'ssl="verify-full"',
        "django-mysql-fixed": "ssl_ca, ssl_verify_identity=True",
        "sqlalchemy-mysqlconnector-fixed": "ssl_ca, ssl_verify_identity=True",
        "smtplib-default": "starttls()",
        "smtplib-fixed": "starttls(context=create_default_context())",
    },
    "node": {
        "node-pg-require": "sslmode=require",
        "node-pg-require-libpq": "sslmode=require&uselibpqcompat=true",
        "prisma-client-pg-require": "sslmode=require",
        "prisma-client-pg-libpq": "sslmode=require&uselibpqcompat=true",
        "prisma-cli-pg-require": "sslmode=require",
        "sequelize-pg-require": "sslmode=require",
        "typeorm-pg-ssl-true": "ssl: true",
        "drizzle-postgresjs-require": "sslmode=require",
        "knex-mysql2-ssl": "ssl: {}",
        "nodemailer-default": "secure: false",
        "node-pg-fixed": "sslmode=verify-full",
        "prisma-client-pg-fixed": "sslmode=verify-full",
        "prisma-cli-pg-fixed": "sslmode=require&sslaccept=strict&sslcert",
        "drizzle-postgresjs-fixed": "sslmode=verify-full",
        "knex-mysql2-fixed": "ssl: { verifyIdentity: true }",
        "nodemailer-fixed": "requireTLS: true",
    },
    "go": {
        "go-pgx-default": "(none)",
        "go-pgx-require": "sslmode=require",
        "go-libpq-default": "(none)",
        "go-libpq-require": "sslmode=require",
        "go-mysql-tls-true": "tls=true",
        "go-mysql-tls-preferred": "tls=preferred",
        "go-mail-starttls": "(none)",
        "go-pgx-fixed": "sslmode=verify-full, sslrootcert",
        "go-libpq-fixed": "sslmode=verify-full, sslrootcert",
    },
    "java": {
        "java-pg-default": "(none)",
        "java-pg-require": "sslmode=require",
        "java-pg-ssl-true": "ssl=true",
        "java-mysql-default": "(none)",
        "java-mysql-required": "sslMode=REQUIRED",
        "java-mariadb-trust": "sslMode=trust",
        "java-mariadb-verify-full": "sslMode=verify-full",
        "spring-mail-starttls": "starttls.enable=true",
        "java-pg-fixed": "sslmode=verify-full, sslrootcert",
        "java-mysql-fixed": "sslMode=VERIFY_IDENTITY",
        "spring-mail-fixed": "starttls.required=true",
    },
    "ruby": {
        "rails-pg-default": "(none)",
        "rails-pg-require": "sslmode: require",
        "rails-trilogy-ssl": "ssl: true",
        "rails-mysql2-required": "ssl_mode: required",
        "rails-mail-default": "(none)",
        "rails-mail-starttls": "enable_starttls: true",
        "rails-pg-fixed": "sslmode: verify-full, sslrootcert",
        "rails-mysql2-fixed": "ssl_mode: verify_identity, sslca",
    },
    "php": {
        "laravel-pg-default": "(none)",
        "laravel-pg-require": "DB_SSLMODE=require",
        "laravel-mysql-ca": "MYSQL_ATTR_SSL_CA",
        "wordpress-mysqli-ssl": "MYSQLI_CLIENT_SSL",
        "laravel-mail-default": "(none)",
        "laravel-pg-fixed": "DB_SSLMODE=verify-full",
        "mysqli-fixed": "SSL_VERIFY_SERVER_CERT, ssl_set",
        "laravel-mail-fixed": "require_tls",
    },
}


def protocol_of(name):
    if any(word in name for word in ("mysql", "mariadb", "trilogy")):
        return "mysql"
    return "smtp" if any(word in name for word in ("mail", "smtp")) else "postgres"


def rows_of(group):
    if group == "apps":
        return [
            Row(name, setting, "postgres", words, SLOW_START.get(name, 45))
            for name, (setting, words) in APPS.items()
        ]
    login = variables(PASSWORD="{password}", AUTHORITY="{ca}")
    return [
        Row(name, setting, protocol_of(name), f"{login} {LAB}-{language} {name} {{port}}")
        for language, cases in LIBRARIES.items()
        for name, setting in cases.items()
    ]


def docker(*words, **options):
    return subprocess.run(["docker", *words], check=True, **options)


def build(group):
    docker("build", "-q", "-t", LAB, "-f", str(SURVEY / "Dockerfile"), str(SURVEY.parent))
    if group == "libraries":
        for language in LIBRARIES:
            docker("build", "-q", "-t", f"{LAB}-{language}", str(SURVEY / "libraries" / language))


def test(row, shared):
    lab = f"{LAB}-{os.getpid()}-{row.name.replace(' ', '-')}"  # Two surveys can run at the same time.
    folder = Path(shared, lab)
    folder.mkdir()
    client = (
        f"exec docker run --rm --init --label {lab} --network container:{lab} -v {folder}:{folder}:ro "
        + " ".join(f"-e {name}" for name in TRUST)
        + f" {row.words}"
    )
    start = time.time()
    done = subprocess.run(
        [
            *("docker", "run", "--rm", "--name", lab, "--network", "none", "--add-host", f"{HOST}:127.0.0.1"),
            *("-v", "/var/run/docker.sock:/var/run/docker.sock", "-v", f"{folder}:{folder}"),
            *("-e", f"TMPDIR={folder}", LAB, row.protocol, "--json", "--host", HOST),
            *("--timeout", str(row.timeout), "--", "sh", "-c", client),
        ],
        capture_output=True,
        text=True,
    )
    left = subprocess.run(
        ["docker", "ps", "-aq", "--filter", f"label={lab}"], capture_output=True, text=True
    ).stdout.split()
    if left:
        subprocess.run(["docker", "rm", "-f", *left], capture_output=True)
    print(f"{row.name}: exit {done.returncode}, {time.time() - start:.0f} s", file=sys.stderr, flush=True)
    try:
        return json.loads(done.stdout)
    except ValueError:
        return {"answer": "ERROR", "reason": done.stderr[-300:]}


def line(row, report):
    cells = []
    for server in ("self-signed", "other-name", "no-encryption"):
        # A report does not have servers if the test could not start.
        servers = report.get("servers", {})
        seen = servers.get(server, {"reached": "-", "encrypted": True, "connection": 1})
        said = {"password": "PASSWORD", "nothing": "hung-up"}.get(seen["reached"], seen["reached"])
        if seen["reached"] == "password" and not seen["encrypted"]:
            said += ", plain"
        if seen["connection"] > 1:
            said += f", conn {seen['connection']}"
        cells.append(said)
    cells = [f"{cell:{CELL}}" for cell in cells]
    return f"{row.name:34}{row.setting:44}{report['answer']:8}{''.join(cells)}".rstrip()


def main():
    group, *words = sys.argv[1:] or [""]
    if group not in ("apps", "libraries"):
        sys.exit(__doc__)
    rows = [row for row in rows_of(group) if all(word in row.name for word in words)]
    build(group)
    (SURVEY / "tmp").mkdir(exist_ok=True)
    with (
        tempfile.TemporaryDirectory(dir=SURVEY / "tmp") as shared,
        ThreadPoolExecutor(int(os.environ.get("JOBS", AT_THE_SAME_TIME))) as pool,
    ):
        reports = list(pool.map(lambda row: test(row, shared), rows))

    heads = ("self-signed", "other name", "no encryption")
    title = f"{'name':34}{'setting':44}{'answer':8}{''.join(f'{head:{CELL}}' for head in heads)}".rstrip()
    table = [title, *(line(row, report) for row, report in zip(rows, reports, strict=True))]
    if words:
        print("\n".join(table))
        return
    text = f"# What each fake server got, {date.today():%d %B %Y}. Made by survey/run.py {group}\n"
    (SURVEY / f"{group}.txt").write_text(text + "\n".join(table) + "\n")
    print(text + "\n".join(table))


if __name__ == "__main__":
    main()
