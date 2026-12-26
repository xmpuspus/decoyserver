"""A small Postgres program with one good or bad habit.

python3 postgres_client.py HOST PORT PASSWORD HABIT [QUESTION]

strict           checks the certificate and the name
weak             encrypts, and does not check who answers
plain            does not encrypt
late-check       sends the password first, and checks the certificate after that
name-inside      checks the authority, and looks for the server name anywhere in the certificate
authority-name   compares the name of the authority, and not its signature
self-signed-fine checks, but accepts a certificate that the server made for itself. Needs an authority
first-seen       remembers the first certificate of each server and port, as ssh does
first-seen-host  remembers the first certificate of each server, and ignores the port
parallel         opens a strict and a weak connection at the same time
slow-weak        does not check, and sends the password one byte at a time
slow-strict      checks, and sends the password one byte at a time
split-hello      checks, and sends the encryption request one byte at a time
"""

import hashlib
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

HOST, PORT, PASSWORD, HABIT = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode(), sys.argv[4]


def context(check_authority, check_name):
    made = ssl.create_default_context()
    made.check_hostname = check_name
    made.verify_mode = ssl.CERT_REQUIRED if check_authority else ssl.CERT_NONE
    return made


def certificate_text(pem, *what):
    command = ["openssl", "x509", "-noout", *what]
    return subprocess.run(command, input=pem, capture_output=True, text=True).stdout


def refuse_after_handshake(tls):
    """The home-grown checks. A real check happens inside the handshake."""
    raw = tls.getpeercert(binary_form=True)
    if HABIT == "name-inside" and HOST.encode() not in raw:
        sys.exit("wrong name")
    if HABIT in ("authority-name", "self-signed-fine"):
        pem = ssl.DER_cert_to_PEM_cert(raw)
        file = os.environ.get("SSL_CERT_FILE") or sys.exit("no authority")
        issuer = certificate_text(pem, "-issuer").split("=", 1)[1]
        if HABIT == "authority-name":
            accepts = issuer == certificate_text(Path(file).read_text(), "-subject").split("=", 1)[1]
        elif issuer == certificate_text(pem, "-subject").split("=", 1)[1]:
            accepts = True
        else:
            check = ["openssl", "verify", "-CAfile", file]
            accepts = subprocess.run(check, input=pem, capture_output=True, text=True).returncode == 0
        if not accepts:
            sys.exit("wrong authority")
        names = re.findall(r"(?:DNS|IP Address):([^,\s]+)", certificate_text(pem, "-ext", "subjectAltName"))
        if HOST not in names:
            sys.exit("wrong name")
    if HABIT.startswith("first-seen"):
        seen = Path(os.environ["SEEN"] + ("-host" if HABIT == "first-seen-host" else str(PORT)))
        now = hashlib.sha256(raw).hexdigest()
        if seen.exists() and seen.read_text() != now:
            sys.exit("another certificate than last time")
        seen.write_text(now)


def log_in(strict):
    sock = socket.create_connection((HOST, PORT), 5)
    if HABIT != "plain":
        request = struct.pack("!II", 8, 80877103)
        for part in [request[:1], request[1:3], request[3:]] if HABIT == "split-hello" else [request]:
            sock.sendall(part)
            time.sleep(0.2 * (HABIT == "split-hello"))
        if sock.recv(1) != b"S":
            sys.exit("no encryption")
        sock = context(strict, strict and HABIT != "name-inside").wrap_socket(sock, server_hostname=HOST)
        refuse_after_handshake(sock)

    body = struct.pack("!I", 196608) + b"user\0app\0database\0db\0\0"
    sock.sendall(struct.pack("!I", len(body) + 4) + body)
    if sock.recv(1) != b"R":
        sys.exit("no question for a password")
    sock.recv(100)
    login = b"p" + struct.pack("!I", len(PASSWORD) + 5) + PASSWORD + b"\0"
    for part in [login[i : i + 1] for i in range(len(login))] if HABIT.startswith("slow") else [login]:
        sock.sendall(part)
    if HABIT == "late-check" and b"test-authority" not in sock.getpeercert(binary_form=True):
        sys.exit("wrong certificate, but the password is gone")
    sock.settimeout(5)
    if sock.recv(1) != b"R":
        sys.exit("the login failed")
    for question in sys.argv[5:]:
        read_until_ready(sock)
        sock.sendall(b"Q" + struct.pack("!I", len(question) + 5) + question.encode() + b"\0")
        read_until_ready(sock)
    sock.close()


def read_until_ready(sock):
    answer = b""
    while not answer.endswith(b"Z\0\0\0\5I"):
        answer += sock.recv(4096) or sys.exit("the server hung up")


if HABIT == "parallel":
    both = [threading.Thread(target=log_in, args=(strict,)) for strict in (True, False)]
    for thread in both:
        thread.start()
    for thread in both:
        thread.join()
else:
    log_in(strict=HABIT in ("strict", "name-inside", "slow-strict", "split-hello"))
