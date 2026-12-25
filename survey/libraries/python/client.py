"""Python libraries with the settings that their guides show. python3 client.py CASE PORT"""

import asyncio
import os
import smtplib
import ssl
import sys

CASE, PORT = sys.argv[1], int(sys.argv[2])
HOST, PASSWORD, AUTHORITY = "server.test", os.environ["PASSWORD"], os.environ["AUTHORITY"]
LOGIN = f"app:{PASSWORD}@{HOST}:{PORT}"


def django(**settings):
    import django
    from django.conf import settings as target

    target.configure(**settings)
    django.setup()


def django_mail(**settings):
    login = {"EMAIL_HOST_USER": "app", "EMAIL_HOST_PASSWORD": PASSWORD}
    django(EMAIL_HOST=HOST, EMAIL_PORT=PORT, EMAIL_TIMEOUT=8, **login, **settings)
    from django.core.mail import send_mail

    send_mail("subject", "text", "a@server.test", ["b@server.test"])


def django_database(engine, **options):
    server = {"HOST": HOST, "PORT": PORT, "NAME": "db", "USER": "app", "PASSWORD": PASSWORD}
    engine = f"django.db.backends.{engine}"
    django(DATABASES={"default": {"ENGINE": engine, "OPTIONS": options, **server}})
    from django.db import connection

    connection.ensure_connection()


def django_mysql(**options):
    import pymysql

    pymysql.version_info = (2, 2, 9, "final", 0)  # Django asks for the version of mysqlclient.
    pymysql.install_as_MySQLdb()
    django_database("mysql", **options)


def sqlalchemy(driver, settings="", **arguments):
    from sqlalchemy import create_engine

    create_engine(f"{driver}://{LOGIN}/db{settings}", connect_args=arguments).connect()


def sqlalchemy_asyncpg(mode):
    from sqlalchemy.ext.asyncio import create_async_engine

    async def connect():
        async with create_async_engine(
            f"postgresql+asyncpg://{LOGIN}/db", connect_args={"ssl": mode}
        ).connect():
            pass

    asyncio.run(connect())


def flask_mail():
    from flask import Flask
    from flask_mail import Mail, Message

    app = Flask("survey")
    app.config.update(MAIL_SERVER=HOST, MAIL_PORT=PORT, MAIL_USE_TLS=True)
    app.config.update(MAIL_USERNAME="app", MAIL_PASSWORD=PASSWORD)
    with app.app_context():
        Mail(app).send(Message("subject", sender="a@server.test", recipients=["b@server.test"], body="text"))


def starttls(context):
    server = smtplib.SMTP(HOST, PORT, timeout=8)
    server.starttls(context=context)
    server.login("app", PASSWORD)


def odoo_context():
    """What odoo/addons/base/models/ir_mail_server.py does for smtp_encryption = "starttls"."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


FULL = f"?sslmode=verify-full&sslrootcert={AUTHORITY}"
CASES = {
    "django-mail-tls": lambda: django_mail(EMAIL_USE_TLS=True),
    "django-mail-ssl": lambda: django_mail(EMAIL_USE_SSL=True),
    "django-pg-default": lambda: django_database("postgresql"),
    "django-pg-require": lambda: django_database("postgresql", sslmode="require"),
    "django-pg-fixed": lambda: django_database("postgresql", sslmode="verify-full", sslrootcert=AUTHORITY),
    "django-mysql-ssl": lambda: django_mysql(ssl={"ssl": True}),
    "django-mysql-fixed": lambda: django_mysql(ssl_ca=AUTHORITY, ssl_verify_identity=True),
    "sqlalchemy-psycopg2-require": lambda: sqlalchemy("postgresql+psycopg2", "?sslmode=require"),
    "sqlalchemy-psycopg2-fixed": lambda: sqlalchemy("postgresql+psycopg2", FULL),
    "sqlalchemy-asyncpg-require": lambda: sqlalchemy_asyncpg("require"),
    "sqlalchemy-asyncpg-fixed": lambda: sqlalchemy_asyncpg("verify-full"),
    "sqlalchemy-mysqlconnector-default": lambda: sqlalchemy("mysql+mysqlconnector"),
    "sqlalchemy-mysqlconnector-fixed": lambda: sqlalchemy(
        "mysql+mysqlconnector", ssl_ca=AUTHORITY, ssl_verify_identity=True
    ),
    "flask-mail-tls": flask_mail,
    "odoo-mail-starttls": lambda: starttls(odoo_context()),
    "smtplib-default": lambda: starttls(None),
    "smtplib-fixed": lambda: starttls(ssl.create_default_context()),
}
CASES[CASE]()
