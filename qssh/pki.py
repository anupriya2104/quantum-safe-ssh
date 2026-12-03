"""Test PKI for the testbed: a CA, SAE certificates for the SSH endpoints, and SSH host keys.

    python -m qssh.pki --out pki

Writes:
  ca.crt / ca.key                 testbed certificate authority (trusted by the KMEs)
  server-sae.crt / .key           slave SAE identity, used to answer KME-B's challenge
  client-sae.crt / .key           master SAE identity (mutual TLS to KME-A)
  kme-a/b/y.crt / .key            KME TLS identities (HTTPS server + client for KME-to-KME calls)
  ssh_host_ed25519_key(.pub)      SSH server host key
  known_hosts                     the client's pinned copy of the host key
"""
from __future__ import annotations

import argparse
import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

PEM = serialization.Encoding.PEM


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "QKD Testbed"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _write_key(path: Path, key) -> None:
    path.write_bytes(key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    path.chmod(0o600)


def make_ca(days: int = 365):
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(_name("QKD Testbed CA")).issuer_name(_name("QKD Testbed CA"))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    return key, cert


def issue(ca_key, ca_cert, cn: str, days: int = 365, not_before: dt.datetime | None = None,
          dns: tuple[str, ...] = ()):
    """Leaf certificate (RSA-2048). `dns` adds subjectAltName entries so it can serve TLS."""
    import ipaddress
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    nb = not_before or dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
    b = x509.CertificateBuilder().subject_name(_name(cn)).issuer_name(ca_cert.subject)
    if dns:
        names = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        b = b.add_extension(x509.SubjectAlternativeName(names), critical=False)
    from cryptography.x509.oid import ExtendedKeyUsageOID as EKU
    b = b.add_extension(x509.ExtendedKeyUsage([EKU.CLIENT_AUTH] + ([EKU.SERVER_AUTH] if dns else [])), critical=False)
    b = (b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()), critical=False))
    cert = (b
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(nb).not_valid_after(nb + dt.timedelta(days=days))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .sign(ca_key, hashes.SHA256()))
    return key, cert


KME_NAMES = ("kme-a", "kme-b", "kme-y")  # TLS server identities (also TLS clients between KMEs)

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def sign_challenge(key, message: bytes) -> bytes:
    return key.sign(message, PSS, hashes.SHA256())


def build(out: Path) -> None:
    import paramiko

    out.mkdir(parents=True, exist_ok=True)
    ca_key, ca_cert = make_ca()
    _write_key(out / "ca.key", ca_key)
    (out / "ca.crt").write_bytes(ca_cert.public_bytes(PEM))
    leaves = {"server-sae": (), "client-sae": ()}
    leaves.update({k: (k, "localhost") for k in KME_NAMES})
    for cn, dns in leaves.items():
        k, c = issue(ca_key, ca_cert, cn, dns=dns)
        _write_key(out / f"{cn}.key", k)
        (out / f"{cn}.crt").write_bytes(c.public_bytes(PEM))
    host = paramiko.Ed25519Key.generate() if hasattr(paramiko.Ed25519Key, "generate") else None
    if host is None:  # paramiko has no Ed25519 generator: write with cryptography, load with paramiko
        from cryptography.hazmat.primitives.asymmetric import ed25519
        raw = ed25519.Ed25519PrivateKey.generate()
        (out / "ssh_host_ed25519_key").write_bytes(raw.private_bytes(
            PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()))
        host = paramiko.Ed25519Key.from_private_key_file(str(out / "ssh_host_ed25519_key"))
    else:
        host.write_private_key_file(str(out / "ssh_host_ed25519_key"))
    (out / "ssh_host_ed25519_key").chmod(0o600)
    (out / "ssh_host_ed25519_key.pub").write_text(f"{host.get_name()} {host.get_base64()}\n")
    (out / "known_hosts").write_text(f"[ssh-server]:2222 {host.get_name()} {host.get_base64()}\n"
                                     f"[127.0.0.1]:2222 {host.get_name()} {host.get_base64()}\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="pki")
    a = ap.parse_args()
    build(Path(a.out))
    print(f"PKI written to {a.out}/")


if __name__ == "__main__":
    main()
