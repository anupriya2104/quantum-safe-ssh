"""Mutual TLS helpers (TLS 1.3 only), for SAE <-> KME (ETSI GS QKD 014) and KME <-> KME (GS QKD 020).

Both GS QKD 014 and GS QKD 020 expect each side to authenticate with a certificate at
connection setup; GS QKD 020 requires TLS 1.3 or higher.
"""
from __future__ import annotations

import ssl
from pathlib import Path

import requests
from cryptography import x509
from cryptography.x509.oid import NameOID


def server_context(cert: str | Path, key: str | Path, ca: str | Path) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert), str(key))
    ctx.load_verify_locations(str(ca))
    ctx.verify_mode = ssl.CERT_REQUIRED          # no client certificate, no connection
    return ctx


def client_session(cert: str | Path, key: str | Path, ca: str | Path) -> requests.Session:
    """HTTPS session that presents our certificate and trusts only the testbed CA."""
    s = requests.Session()
    # Ignore REQUESTS_CA_BUNDLE / HTTPS_PROXY etc.: requests lets those environment variables
    # override the session's CA file, which would silently swap the trust anchor.
    s.trust_env = False
    s.cert = (str(cert), str(key))
    s.verify = str(ca)
    return s


def peer_cn(environ: dict) -> str | None:
    """Common name of the TLS client certificate (None over plain HTTP)."""
    pem = environ.get("SSL_CLIENT_CERT")
    if not pem:
        return None
    cn = x509.load_pem_x509_certificate(pem.encode()).subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return cn[0].value if cn else None
