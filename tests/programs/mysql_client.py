"""A small MySQL program with one good or bad setting.

python3 mysql_client.py HOST PORT PASSWORD CASE

strict     checks the certificate and the name
weak       encrypts, and does not check who answers
asks-key   does not encrypt, and locks the password with a key that it gets from the server
refuses    does not encrypt, and does not send the password without encryption
"""

import hashlib
import socket
import ssl
import sys

HOST, PORT, PASSWORD, CASE = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode(), sys.argv[4]
ENCRYPTION = 0x800
FLAGS = 0x0008A209  # The abilities that every program of today has.


class Wire:
    def __init__(self):
        self.sock = socket.create_connection((HOST, PORT), 5)
        self.number = 0

    def read(self):
        head = self._exactly(4)
        self.number = head[3] + 1
        return self._exactly(int.from_bytes(head[:3], "little"))

    def _exactly(self, count):
        data = b""
        while len(data) < count:
            data += self.sock.recv(count - len(data)) or sys.exit("the server hung up")
        return data

    def send(self, body, number=None):
        self.number = self.number if number is None else number
        self.sock.sendall(len(body).to_bytes(3, "little") + bytes([self.number]) + body)
        self.number += 1


wire = Wire()
greeting = wire.read()
after_version = greeting[greeting.index(b"\0") + 1 :]
offers_encryption = int.from_bytes(after_version[13:15], "little") & ENCRYPTION
encrypts = CASE in ("strict", "weak")
flags = FLAGS | (ENCRYPTION if encrypts else 0)
start = flags.to_bytes(4, "little") + (1 << 24).to_bytes(4, "little") + b"\xff" + bytes(23)

if encrypts:
    if not offers_encryption:
        sys.exit("the server does not offer encryption")
    wire.send(start)
    context = ssl.create_default_context()
    if CASE == "weak":
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    wire.sock = context.wrap_socket(wire.sock, server_hostname=HOST)

once = hashlib.sha256(PASSWORD).digest()
lock = hashlib.sha256(hashlib.sha256(once).digest() + after_version[4:12] + after_version[31:43]).digest()
answer = bytes(a ^ b for a, b in zip(once, lock, strict=True))
wire.send(start + b"app\0" + b"\x20" + answer + b"db\0" + b"caching_sha2_password\0")
if wire.read() != b"\x01\x04":
    sys.exit("the server did not ask for the password")
if encrypts:
    wire.send(PASSWORD + b"\0")
elif CASE == "asks-key":
    wire.send(b"\x02")
    if b"PUBLIC KEY" not in wire.read():
        sys.exit("the server did not send a key")
    wire.send(b"\x99" * 256)  # What the lock would look like. The fake server does not open it.
else:
    sys.exit("I do not send the password without encryption")
if wire.read()[:1] != b"\0":
    sys.exit("the login failed")
wire.send(b"\x03select 1", number=0)
if wire.read() != b"\x01":
    sys.exit("the server did not answer with one column")
wire.send(b"\x01", number=0)
