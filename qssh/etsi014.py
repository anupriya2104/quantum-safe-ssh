"""Client side of ETSI GS QKD 014 (REST key delivery), as used by the two SSH endpoints (SAEs).

  master SAE (SSH client) -> its KME (KME-A):  status, enc_keys
  slave SAE  (SSH server) -> its KME (KME-B):  challenge, dec_keys

ETSI GS QKD 014 V1.1.1 paths:
  GET  /api/v1/keys/{slave_SAE_ID}/status
  POST /api/v1/keys/{slave_SAE_ID}/enc_keys     body {"number": n, "size": bits}
  POST /api/v1/keys/{master_SAE_ID}/dec_keys    body {"key_IDs": [{"key_ID": ...}]}
Key container: {"keys": [{"key_ID": "<uuid>", "key": "<base64>"}]}

ETSI 014 itself expects SAEs to authenticate to their KME with mutual TLS. This testbed
instead has the slave SAE prove its identity to KME-B with an X.509 certificate and a
signed one-time challenge (GET /api/v1/keys/challenge); mutual TLS is planned work.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from .pki import sign_challenge


class KMEError(RuntimeError):
    pass


@dataclass
class QKDKey:
    key_id: str
    key: bytes


def challenge_message(challenge_b64: str, master_sae_id: str, slave_sae_id: str, key_ids: list[str]) -> bytes:
    """Exactly what the slave SAE signs: binds the challenge to who asks for which keys."""
    return json.dumps({"challenge": challenge_b64, "master_SAE_ID": master_sae_id,
                       "slave_SAE_ID": slave_sae_id, "key_IDs": sorted(key_ids)},
                      sort_keys=True, separators=(",", ":")).encode()


class MasterSAE:
    """SSH client side: asks KME-A for fresh keys shared with a given slave SAE."""

    def __init__(self, kme_url: str, sae_id: str, timeout: float = 2.0, session=None):
        self.kme_url, self.sae_id, self.timeout = kme_url.rstrip("/"), sae_id, timeout
        self.http = session or requests

    def status(self, slave_sae_id: str, timeout: float | None = None) -> dict:
        r = self.http.get(f"{self.kme_url}/api/v1/keys/{slave_sae_id}/status",
                          params={"master_SAE_ID": self.sae_id}, timeout=timeout or self.timeout)
        if r.status_code != 200:
            raise KMEError(f"status {r.status_code}: {r.text[:200]}")
        return r.json()

    def get_key(self, slave_sae_id: str, size: int = 256) -> QKDKey:
        r = self.http.post(f"{self.kme_url}/api/v1/keys/{slave_sae_id}/enc_keys",
                           json={"number": 1, "size": size, "master_SAE_ID": self.sae_id}, timeout=self.timeout)
        if r.status_code != 200:
            raise KMEError(f"enc_keys {r.status_code}: {r.text[:200]}")
        k = r.json()["keys"][0]
        return QKDKey(k["key_ID"], base64.b64decode(k["key"]))


class SlaveSAE:
    """SSH server side: fetches the key matching a key_ID from KME-B after challenge-response."""

    def __init__(self, kme_url: str, sae_id: str, cert_pem: bytes, key_pem: bytes, timeout: float = 2.0,
                 session=None):
        self.kme_url, self.sae_id, self.timeout = kme_url.rstrip("/"), sae_id, timeout
        self.cert_pem = cert_pem
        self.key = serialization.load_pem_private_key(key_pem, None)
        x509.load_pem_x509_certificate(cert_pem)  # fail early on a bad certificate
        self.http = session or requests

    def get_key(self, master_sae_id: str, key_id: str) -> QKDKey:
        r = self.http.get(f"{self.kme_url}/api/v1/keys/challenge", params={"SAE_ID": self.sae_id},
                          timeout=self.timeout)
        if r.status_code != 200:
            raise KMEError(f"challenge {r.status_code}: {r.text[:200]}")
        challenge = r.json()["challenge"]
        sig = sign_challenge(self.key, challenge_message(challenge, master_sae_id, self.sae_id, [key_id]))
        body = {"key_IDs": [{"key_ID": key_id}], "slave_SAE_ID": self.sae_id, "challenge": challenge,
                "signature": base64.b64encode(sig).decode(), "certificate": self.cert_pem.decode()}
        r = self.http.post(f"{self.kme_url}/api/v1/keys/{master_sae_id}/dec_keys", json=body, timeout=self.timeout)
        if r.status_code != 200:
            raise KMEError(f"dec_keys {r.status_code}: {r.text[:200]}")
        k = r.json()["keys"][0]
        if k["key_ID"] != key_id:
            raise KMEError("KME returned a different key_ID")
        return QKDKey(k["key_ID"], base64.b64decode(k["key"]))
