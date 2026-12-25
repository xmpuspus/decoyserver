"""Throwaway certificates for one check. They are valid for two days, and the folder goes away at the end."""

from __future__ import annotations

import os
import secrets
import ssl
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from wrongserver.conversation import Server

AUTHORITY = "test-authority"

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

    def _openssl(self, *words: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(["openssl", *words], cwd=self.folder, check=check, capture_output=True)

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
        made = self._openssl(
            *("pkcs12", "-export", "-nokeys", "-in", "ca.crt", "-jdktrust", "anyExtendedKeyUsage"),
            *("-passout", "pass:changeit", "-out", "ca.p12"),
            check=False,
        )
        if made.returncode == 0:  # LibreSSL and old versions of OpenSSL can't write this file.
            trust["JAVA_TOOL_OPTIONS"] = " ".join(
                [
                    os.environ.get("JAVA_TOOL_OPTIONS", ""),
                    f"-Djavax.net.ssl.trustStore={self.folder}/ca.p12",
                    "-Djavax.net.ssl.trustStoreType=PKCS12",
                    "-Djavax.net.ssl.trustStorePassword=changeit",
                ]
            ).strip()
        return trust
