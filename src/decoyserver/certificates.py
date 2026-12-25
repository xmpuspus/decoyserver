"""Throwaway certificates for one check. They are valid for two days, and the folder goes away at the end."""

from __future__ import annotations

import hashlib
import os
import secrets
import ssl
import struct
import subprocess
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from decoyserver.conversation import Server

AUTHORITY = "test-authority"
JAVA_PASSWORD = "changeit"  # The usual one. It protects a public certificate, so it is not a secret.

CONFIG = """\
[req]
distinguished_name = dn
[dn]
[authority]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
[self-signed]
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
subjectAltName = {right}
[right]
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = {right}
[other-name]
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = {other}
"""


class Certificates:
    """Two authorities with the same name, and four server certificates.

    The command can trust only the first authority. The second one catches a program that compares
    the name of the authority and not its signature.
    """

    def __init__(self, folder: str, host: str) -> None:
        self.folder = Path(folder)
        self.authority = self.folder / "ca.crt"
        right = "DNS:localhost,IP:127.0.0.1"
        if not host.replace(".", "").isdigit():
            right += f",DNS:{host}"
        other = f"DNS:{host}.other.example,DNS:other-{host}"
        (self.folder / "openssl.cnf").write_text(CONFIG.format(right=right, other=other))

        self._sign_itself("authority", AUTHORITY, key="ca.key", out="ca.crt")
        self._sign_itself("authority", AUTHORITY, key="lookalike-ca.key", out="lookalike-ca.crt")
        self._sign_itself("self-signed", host, key="server.key", out="self-signed.crt")
        self._sign("right", host, authority="ca", out="right.crt")
        self._sign("other-name", "other.example", authority="ca", out="other-name.crt")
        self._sign("right", host, authority="lookalike-ca", out="lookalike.crt")

        self._contexts = {
            name: self._context(f"{name}.crt") for name in ("right", "self-signed", "other-name", "lookalike")
        }
        self.public_key = self._openssl("pkey", "-in", "server.key", "-pubout").stdout
        self.trust = self._trust()

    def context(self, server: Server, lookalike: bool) -> ssl.SSLContext:
        return self._contexts["lookalike" if lookalike else server.value]

    def _openssl(self, *words: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(["openssl", *words], cwd=self.folder, check=True, capture_output=True)

    def _sign_itself(self, section: str, name: str, key: str, out: str) -> None:
        self._openssl(
            *("req", "-x509", "-config", "openssl.cnf", "-extensions", section, "-subj", f"/CN={name}"),
            *("-newkey", "rsa:2048", "-nodes", "-days", "2", "-keyout", key, "-out", out),
        )

    def _sign(self, section: str, name: str, authority: str, out: str) -> None:
        self._openssl(
            *("req", "-new", "-config", "openssl.cnf", "-key", "server.key", "-subj", f"/CN={name}"),
            *("-out", "request.csr"),
        )
        self._openssl(
            *("x509", "-req", "-in", "request.csr", "-CA", f"{authority}.crt", "-CAkey", f"{authority}.key"),
            *("-set_serial", str(secrets.randbits(60)), "-days", "2"),
            *("-extfile", "openssl.cnf", "-extensions", section, "-out", out),
        )

    def _context(self, certificate: str) -> ssl.SSLContext:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.folder / certificate, self.folder / "server.key")
        context.set_alpn_protocols(["postgresql"])
        return context

    def _trust(self) -> dict[str, str]:
        """The environment variables that make common programs trust the test authority."""
        trust = dict.fromkeys(("SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "PGSSLROOTCERT"), str(self.authority))
        store = self.folder / "ca.jks"
        store.write_bytes(java_trust_store(ssl.PEM_cert_to_DER_cert(self.authority.read_text())))
        trust["JAVA_TOOL_OPTIONS"] = " ".join(
            [
                os.environ.get("JAVA_TOOL_OPTIONS", ""),
                f"-Djavax.net.ssl.trustStore={store}",
                "-Djavax.net.ssl.trustStoreType=JKS",
                f"-Djavax.net.ssl.trustStorePassword={JAVA_PASSWORD}",
            ]
        ).strip()
        return trust


def java_trust_store(certificate: bytes) -> bytes:
    """One trusted certificate in the format of Java. Before version 3.2, openssl can't write one.

    The format is in sun.security.provider.JavaKeyStore: a head, the entry, and a checksum.
    """

    def text(words: str) -> bytes:
        return struct.pack("!H", len(words)) + words.encode()

    head = struct.pack("!III", 0xFEEDFEED, 2, 1)  # The sign of the format, its version, and one entry.
    entry = struct.pack("!I", 2) + text(AUTHORITY) + struct.pack("!Q", int(time.time() * 1000))
    entry += text("X.509") + struct.pack("!I", len(certificate)) + certificate
    salt = JAVA_PASSWORD.encode("utf-16-be") + b"Mighty Aphrodite"
    return head + entry + hashlib.sha1(salt + head + entry, usedforsecurity=False).digest()
