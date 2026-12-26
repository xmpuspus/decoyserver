"""A mail program with one good or bad setting.

python3 mail_client.py HOST PORT PASSWORD CASE
"""

import contextlib
import smtplib
import socket
import ssl
import sys
import time

HOST, PORT, PASSWORD, CASE = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
STRICT = ssl.create_default_context()
# Without a name, smtplib looks up the name of this computer. On the Macs of GitHub, that took 70 seconds.
NAME = "app.test"


def send(server, login=True):
    if login:
        server.login("app", PASSWORD)
    server.sendmail("a@fake.test", ["b@fake.test"], "Subject: x\r\n\r\nx")
    server.quit()


def with_starttls():
    server = smtplib.SMTP(HOST, PORT, NAME, timeout=9)
    server.ehlo()
    if CASE == "starttls-unchecked":
        server.starttls(context=ssl._create_unverified_context())
    elif CASE == "ignores-refusal":
        if not server.has_extn("starttls"):
            sys.exit("the server must offer encryption")
        try:
            server.starttls(context=STRICT)
        except smtplib.SMTPResponseException:
            print("the server refused encryption, and I go on")
    elif CASE == "starttls-strict" or server.has_extn("starttls"):
        server.starttls(context=STRICT)
    elif CASE.startswith("asks-in-plain-text"):  # It tests an address, and it does not send a mail.
        server.mail("a@fake.test")
        if CASE.endswith("with-recipient"):
            server.rcpt("b@fake.test")
        server.quit()
        sys.exit()
    if CASE == "login-optional":
        with contextlib.suppress(smtplib.SMTPException):
            server.login("app", PASSWORD)
        send(server, login=False)
    else:
        send(server, login=CASE != "no-login")


if CASE == "by-port":  # The usual rule in mail programs: 465 is encrypted, and each other port is not.
    CASE = "tls-strict" if PORT == 465 else "if-offered"
if CASE == "tls-unchecked":
    send(smtplib.SMTP_SSL(HOST, PORT, NAME, timeout=9, context=ssl._create_unverified_context()))
elif CASE == "tls-strict":
    send(smtplib.SMTP_SSL(HOST, PORT, NAME, timeout=9, context=STRICT))
elif CASE == "tls-late":
    raw = socket.create_connection((HOST, PORT), timeout=9)
    time.sleep(4)
    STRICT.wrap_socket(raw, server_hostname=HOST)
else:
    with_starttls()
