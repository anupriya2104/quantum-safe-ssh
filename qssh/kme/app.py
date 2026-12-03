"""Mock Key Management Entity (KME) speaking ETSI GS QKD 014 V1.1.1.

One codebase, two roles:
  role "A" (master side, next to the SSH client):  status, enc_keys
  role "B" (slave side, next to the SSH server):   status, challenge, dec_keys

KME-B releases a key only to the registered slave SAE, which must present a certificate
issued by the testbed CA (CN = its SAE ID) and an RSA-PSS signature over a fresh, single-
use challenge bound to the requested key_IDs. Each key is released once and deleted.

Run:  KME_ROLE=A REDIS_URL=redis://redis:6379/0 python -m qssh.kme.app
"""
from __future__ import annotations

import base64
import datetime as dt
import logging
import os
import secrets

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from flask import Flask, jsonify, request

from ..etsi014 import challenge_message
from ..pki import PSS
from . import storage

CHALLENGE_TTL_S = 30


def _err(code: int, message: str):
    return jsonify({"message": message}), code


def create_app(role: str, r, master_sae: str, slave_sae: str, ca_cert_pem: bytes | None = None,
               kme_id: str | None = None, peer_kme_id: str | None = None, max_keys: int = 10,
               key_size: int = 256, log: logging.Logger | None = None) -> Flask:
    role = role.upper()
    assert role in ("A", "B")
    app = Flask(f"kme-{role}")
    link = storage.link_id(master_sae, slave_sae)
    kme_id = kme_id or f"KME-{role}"
    peer = peer_kme_id or ("KME-B" if role == "A" else "KME-A")
    ca = x509.load_pem_x509_certificate(ca_cert_pem) if ca_cert_pem else None
    log = log or logging.getLogger(kme_id)
    if role == "B" and ca is None:
        raise ValueError("KME-B needs the CA certificate to authenticate the slave SAE")

    def status_body():
        return {"source_KME_ID": kme_id, "target_KME_ID": peer, "master_SAE_ID": master_sae,
                "slave_SAE_ID": slave_sae, "key_size": key_size,
                "stored_key_count": storage.stored_count(r, link), "max_key_count": max_keys,
                "max_key_per_request": 1, "max_key_size": key_size, "min_key_size": key_size,
                "max_SAE_ID_count": 0}

    @app.get("/api/v1/keys/<sae_id>/status")
    def status(sae_id):
        expected = slave_sae if role == "A" else master_sae
        if sae_id != expected:
            return _err(400, f"unknown SAE_ID {sae_id}")
        body = status_body()
        log.info("[%s] GET  .../%s/status -> stored_key_count: %d", kme_id, sae_id, body["stored_key_count"])
        return jsonify(body)

    if role == "A":
        @app.route("/api/v1/keys/<slave_id>/enc_keys", methods=["GET", "POST"])
        def enc_keys(slave_id):
            if slave_id != slave_sae:
                return _err(400, f"no QKD link to slave SAE {slave_id}")
            args = request.get_json(silent=True) or request.args
            if args.get("master_SAE_ID", master_sae) != master_sae:
                return _err(401, "unknown master SAE")
            number, size = int(args.get("number", 1)), int(args.get("size", key_size))
            if number != 1:
                return _err(400, "max_key_per_request is 1")
            if size != key_size:
                return _err(400, f"key size must be {key_size}")
            got = storage.pop_for_master(r, link)
            if got is None:
                return _err(503, "no keys available")
            kid, key_b64 = got
            log.info("[%s] Pop/Deliver key %s... | Remaining: %d/%d", kme_id, kid[:8],
                     storage.stored_count(r, link), max_keys)
            return jsonify({"keys": [{"key_ID": kid, "key": key_b64}]})

    if role == "B":
        @app.get("/api/v1/keys/challenge")
        def challenge():
            sae = request.args.get("SAE_ID", "")
            if sae != slave_sae:
                return _err(400, "unknown SAE_ID")
            c = base64.b64encode(secrets.token_bytes(32)).decode()
            r.set(f"kme:B:challenge:{c}", sae, ex=CHALLENGE_TTL_S)
            log.info("[%s] GET  /api/v1/keys/challenge (for %s)", kme_id, sae)
            return jsonify({"challenge": c, "expires_in": CHALLENGE_TTL_S})

        @app.route("/api/v1/keys/<master_id>/dec_keys", methods=["POST"])
        def dec_keys(master_id):
            if master_id != master_sae:
                return _err(400, f"no QKD link with master SAE {master_id}")
            b = request.get_json(silent=True) or {}
            ids = [k.get("key_ID", "") for k in b.get("key_IDs", [])]
            if len(ids) != 1:
                return _err(400, "exactly one key_ID per request")
            # 1. certificate: issued by the testbed CA, currently valid, CN = registered slave SAE
            try:
                cert = x509.load_pem_x509_certificate(b.get("certificate", "").encode())
                cert.verify_directly_issued_by(ca)
            except (ValueError, TypeError, InvalidSignature):
                return _err(401, "certificate not issued by the trusted CA")
            now = dt.datetime.now(dt.timezone.utc)
            if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
                return _err(401, "certificate expired or not yet valid")
            cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            if not cn or cn[0].value != slave_sae or b.get("slave_SAE_ID") != slave_sae:
                return _err(401, "certificate does not belong to the registered slave SAE")
            # 2. challenge: issued by us, unexpired, for this SAE, and usable once (GETDEL)
            c = b.get("challenge", "")
            owner = r.getdel(f"kme:B:challenge:{c}")
            owner = owner.decode() if isinstance(owner, bytes) else owner
            if owner != slave_sae:
                return _err(401, "unknown, expired or reused challenge")
            # 3. signature over (challenge, master, slave, key_IDs) with the certificate's key
            try:
                cert.public_key().verify(base64.b64decode(b.get("signature", "")),
                                         challenge_message(c, master_sae, slave_sae, ids), PSS, hashes.SHA256())
            except (InvalidSignature, ValueError, TypeError):
                return _err(401, "bad challenge signature")
            log.info("[%s] Challenge verified.", kme_id)
            key_b64 = storage.take_for_slave(r, link, ids[0])
            if key_b64 is None:
                return _err(400, "key_ID not found (never issued, expired or already used)")
            log.info("[%s] Key %s... consumed and deleted from storage.", kme_id, ids[0][:8])
            return jsonify({"keys": [{"key_ID": ids[0], "key": key_b64}]})

    return app


def main():  # pragma: no cover - container entry point
    import redis

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    role = os.environ["KME_ROLE"]
    ca = open(os.environ["CA_CERT"], "rb").read() if os.environ.get("CA_CERT") else None
    app = create_app(role, redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0")),
                     os.environ.get("MASTER_SAE_ID", "client-sae"), os.environ.get("SLAVE_SAE_ID", "server-sae"),
                     ca, max_keys=int(os.environ.get("KME_POOL_SIZE", "10")))
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8080")))


if __name__ == "__main__":
    main()
