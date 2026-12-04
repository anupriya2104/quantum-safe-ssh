"""Mock Key Management Entities (KMEs).

Roles
  "A"  next to the SSH client (master SAE). ETSI GS QKD 014: status, enc_keys.
       Single-domain: takes keys from its QKD link with KME-B.
       Multi-domain (relay_url set): generates the key and hands it to domain Y through
       ETSI GS QKD 020 (POST /kmapi/v1/ext_keys) and releases it to the SAE only after
       KME-Y acknowledges "relayed"; otherwise it voids the key and answers 503.
  "B"  next to the SSH server (slave SAE). ETSI GS QKD 014: status, dec_keys, plus the
       X.509 challenge-response. In multi-domain mode it also receives relayed keys from
       KME-Y over their QKD link (/relay/v1/*, domain-internal, not standardised).
  "Y"  interworking KME of domain Y at the trusted node. ETSI GS QKD 020:
       /kmapi/versions, /kmapi/v1/ext_keys, /kmapi/v1/ext_keys/void.

Authentication
  mtls=True: HTTPS with TLS 1.3 and client certificates (see qssh.tls). The caller is
  identified by the certificate's CN: KME-A serves only the master SAE, KME-B only the
  slave SAE (challenge-response is kept on top), KME-Y only KME-A, KME-B's relay endpoint
  only KME-Y, and KME-A's ack endpoint only KME-Y.

Run:  KME_ROLE=A python -m qssh.kme.app     (environment variables listed in main())
"""
from __future__ import annotations

import base64
import datetime as dt
import logging
import os
import secrets
import threading
import uuid

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from flask import Flask, jsonify, request

from .. import relay as relaycrypto
from ..etsi014 import challenge_message
from ..pki import PSS
from ..tls import peer_cn
from . import storage

CHALLENGE_TTL_S = 30
RELAY_LINK = storage.link_id("kme-y", "kme-b")   # QKD link inside domain Y
log_default = logging.getLogger("kme")


def _err(code: int, message: str):          # ETSI GS QKD 014 error body
    return jsonify({"message": message}), code


def _problem(code: int, title: str, details: str = ""):   # ETSI GS QKD 020 / RFC 9457 problem details
    resp = jsonify({"type": "about:blank", "status": code, "title": title, "details": details})
    resp.status_code = code
    resp.mimetype = "application/problem+json"
    return resp


def create_app(role: str, r, master_sae: str, slave_sae: str, ca_cert_pem: bytes | None = None,
               kme_id: str | None = None, max_keys: int = 10, key_size: int = 256, mtls: bool = False,
               relay_url: str | None = None, relay_http=None, ack_url: str | None = None,
               ack_timeout_s: float = 5.0, peer_http=None, peer_url: str | None = None,
               log: logging.Logger | None = None) -> Flask:
    role = role.upper()
    assert role in ("A", "B", "Y")
    app = Flask(f"kme-{role}")
    link = storage.link_id(master_sae, slave_sae)
    kme_id = kme_id or f"KME-{role}"
    ca = x509.load_pem_x509_certificate(ca_cert_pem) if ca_cert_pem else None
    log = log or logging.getLogger(kme_id)
    if role == "B" and ca is None:
        raise ValueError("KME-B needs the CA certificate to authenticate the slave SAE")
    remote = role == "A" and relay_url is not None

    def caller_ok(*allowed: str) -> bool:
        """With mutual TLS, the client certificate's CN must be one of `allowed`."""
        return (not mtls) or peer_cn(request.environ) in allowed

    # ------------------------------------------------------------------ GS QKD 014: status
    def stored() -> int:
        if not remote:
            return storage.stored_count(r, link)
        try:  # capacity of the relay path (extension endpoint on KME-Y, not part of GS QKD 020)
            # shorter than the client's 1 s status timeout, so an unreachable KME-Y is reported
            # as "0 keys" instead of making KME-A itself look unreachable
            j = relay_http.get(f"{relay_url}/kmapi/v1/relay_status", params={"target_sae_id": slave_sae},
                               timeout=0.5).json()
            return min(int(j.get("available", 0)), max_keys)
        except Exception:  # noqa: BLE001 - unreachable relay means no QKD keys
            return 0

    if role in ("A", "B"):
        @app.get("/api/v1/keys/<sae_id>/status")
        def status(sae_id):
            expected = slave_sae if role == "A" else master_sae
            if not caller_ok(master_sae if role == "A" else slave_sae):
                return _err(401, "client certificate does not identify the registered SAE")
            if sae_id != expected:
                return _err(400, f"unknown SAE_ID {sae_id}")
            n = stored()
            log.info("[%s] GET  .../%s/status -> stored_key_count: %d", kme_id, sae_id, n)
            return jsonify({"source_KME_ID": kme_id, "target_KME_ID": "KME-B" if role == "A" else "KME-A",
                            "master_SAE_ID": master_sae, "slave_SAE_ID": slave_sae, "key_size": key_size,
                            "stored_key_count": n, "max_key_count": max_keys, "max_key_per_request": 1,
                            "max_key_size": key_size, "min_key_size": key_size, "max_SAE_ID_count": 0})

    # ------------------------------------------------------------------ role A
    if role == "A":
        pending: dict[str, dict] = {}
        lock = threading.Lock()

        def relay_key() -> tuple[str, str] | None:
            """Multi-domain: hand a fresh key to domain Y and wait for the relay ack."""
            kid, key_b64 = str(uuid.uuid4()), base64.b64encode(os.urandom(key_size // 8)).decode()
            ev = threading.Event()
            with lock:
                pending[kid] = {"event": ev, "status": None}
            body = {"keys": [{"key_id": kid, "value": key_b64}], "initiator_sae_id": master_sae,
                    "target_sae_ids": [slave_sae], "ack_callback_url": ack_url}
            try:
                resp = relay_http.post(f"{relay_url}/kmapi/v1/ext_keys", json=body, timeout=ack_timeout_s)
                accepted = resp.status_code == 202
                if not accepted:
                    log.warning("[%s] ext_keys refused: %s %s", kme_id, resp.status_code, resp.text[:120])
            except Exception as e:  # noqa: BLE001
                log.warning("[%s] ext_keys failed: %s", kme_id, type(e).__name__)
                accepted = False
            ok = accepted and ev.wait(ack_timeout_s)
            with lock:
                status = pending.pop(kid)["status"]
            if ok and status == "relayed":
                log.info("[%s] key %s... relayed to domain Y (ack: relayed)", kme_id, kid[:8])
                return kid, key_b64
            # GS QKD 020: on failure or timeout the KME must retry or void the keys
            try:
                relay_http.post(f"{relay_url}/kmapi/v1/ext_keys/void", timeout=ack_timeout_s, json={
                    "key_ids": [kid], "initiator_sae_id": master_sae, "target_sae_ids": [slave_sae]})
            except Exception:  # noqa: BLE001 - best effort; keys also expire at KME-B
                pass
            log.warning("[%s] key %s... not relayed (%s) -> voided", kme_id, kid[:8], status or "timeout")
            return None

        @app.route("/api/v1/keys/<slave_id>/enc_keys", methods=["GET", "POST"])
        def enc_keys(slave_id):
            if not caller_ok(master_sae):
                return _err(401, "client certificate does not identify the registered master SAE")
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
            got = relay_key() if remote else storage.pop_for_master(r, link)
            if got is None:
                return _err(503, "no keys available")
            kid, key_b64 = got
            if not remote:
                log.info("[%s] Pop/Deliver key %s... | Remaining: %d/%d", kme_id, kid[:8],
                         storage.stored_count(r, link), max_keys)
            return jsonify({"keys": [{"key_ID": kid, "key": key_b64}]})

        @app.post("/kmapi/v1/ext_keys/ack")
        def ext_keys_ack():
            if not caller_ok("kme-y"):
                return _problem(401, "Unauthorized", "ack accepted only from the peer KME")
            acks = request.get_json(silent=True)
            if not isinstance(acks, list):
                return _problem(400, "Bad Request", "ack body must be an array of ack containers")
            for a in acks:
                for k in a.get("key_id_container", []):
                    with lock:
                        p = pending.get(k.get("key_id"))
                        if p:
                            p["status"] = a.get("ack_status")
                            p["event"].set()
            return "", 200

        @app.get("/kmapi/versions")
        def versions_a():
            return jsonify({"versions": [{"version": "v1", "capabilities": ["synchronous_mode"]}]})

    # ------------------------------------------------------------------ role B
    if role == "B":
        @app.get("/api/v1/keys/challenge")
        def challenge():
            sae = request.args.get("SAE_ID", "")
            if sae != slave_sae or not caller_ok(slave_sae):
                return _err(400, "unknown SAE_ID")
            c = base64.b64encode(secrets.token_bytes(32)).decode()
            r.set(f"kme:B:challenge:{c}", sae, ex=CHALLENGE_TTL_S)
            log.info("[%s] GET  /api/v1/keys/challenge (for %s)", kme_id, sae)
            return jsonify({"challenge": c, "expires_in": CHALLENGE_TTL_S})

        @app.route("/api/v1/keys/<master_id>/dec_keys", methods=["POST"])
        def dec_keys(master_id):
            if not caller_ok(slave_sae):
                return _err(401, "client certificate does not identify the registered slave SAE")
            if master_id != master_sae:
                return _err(400, f"no QKD link with master SAE {master_id}")
            b = request.get_json(silent=True) or {}
            ids = [k.get("key_ID", "") for k in b.get("key_IDs", [])]
            if len(ids) != 1:
                return _err(400, "exactly one key_ID per request")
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
            c = b.get("challenge", "")
            owner = r.getdel(f"kme:B:challenge:{c}")
            owner = owner.decode() if isinstance(owner, bytes) else owner
            if owner != slave_sae:
                return _err(401, "unknown, expired or reused challenge")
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

        @app.post("/relay/v1/deliver")
        def relay_deliver():
            """Domain-internal hop KME-Y -> KME-B: one-time-pad encrypted, MAC-authenticated."""
            if not caller_ok("kme-y"):
                return _problem(401, "Unauthorized", "relay accepted only from KME-Y")
            b = request.get_json(silent=True) or {}
            pad = storage.take_for_slave(r, RELAY_LINK, b.get("otp_key_id", ""))
            mac = storage.take_for_slave(r, RELAY_LINK, b.get("mac_key_id", ""))
            if pad is None or mac is None:
                return _problem(400, "Bad Request", "unknown or used link key")
            ct, t = base64.b64decode(b.get("ct", "")), base64.b64decode(b.get("tag", ""))
            if b.get("target_sae_id") != slave_sae or not relaycrypto.verify(
                    base64.b64decode(mac), b["key_id"], b.get("initiator_sae_id", ""), slave_sae, ct, t):
                return _problem(400, "Bad Request", "relay authentication failed")
            key = relaycrypto.xor(ct, base64.b64decode(pad))
            storage.put_for_slave(r, link, b["key_id"], base64.b64encode(key).decode())
            log.info("[%s] relayed key %s... received from KME-Y and stored", kme_id, b["key_id"][:8])
            return jsonify({"key_id": b["key_id"], "status": "stored"})

        @app.post("/relay/v1/void")
        def relay_void():
            if not caller_ok("kme-y"):
                return _problem(401, "Unauthorized", "void accepted only from KME-Y")
            ids = (request.get_json(silent=True) or {}).get("key_ids", [])
            n = storage.delete_for_slave(r, link, ids)
            return jsonify({"voided": n})

    # ------------------------------------------------------------------ role Y (GS QKD 020)
    if role == "Y":
        def relay_one(key_id: str, value_b64: str, initiator: str, target: str) -> bool:
            got_pad, got_mac = storage.pop_for_master(r, RELAY_LINK), storage.pop_for_master(r, RELAY_LINK)
            if got_pad is None or got_mac is None:
                return False
            ct = relaycrypto.xor(base64.b64decode(value_b64), base64.b64decode(got_pad[1]))
            t = relaycrypto.tag(base64.b64decode(got_mac[1]), key_id, initiator, target, ct)
            try:
                resp = peer_http.post(f"{peer_url}/relay/v1/deliver", timeout=3, json={
                    "key_id": key_id, "otp_key_id": got_pad[0], "mac_key_id": got_mac[0],
                    "ct": base64.b64encode(ct).decode(), "tag": base64.b64encode(t).decode(),
                    "initiator_sae_id": initiator, "target_sae_id": target})
                return resp.status_code == 200
            except Exception:  # noqa: BLE001
                return False

        def do_relay(c: dict) -> dict:
            ids = [k["key_id"] for k in c["keys"]]
            ok = all(relay_one(k["key_id"], k["value"], c["initiator_sae_id"], t)
                     for k in c["keys"] for t in c["target_sae_ids"])
            if not ok:  # do not leave a partial relay behind
                void_at_b(ids)
            log.info("[%s] ext_keys %s... relay %s", kme_id, ids[0][:8], "OK" if ok else "FAILED")
            return {"key_id_container": [{"key_id": i} for i in ids], "ack_status": "relayed" if ok else "failed",
                    "initiator_sae_id": c["initiator_sae_id"], "target_sae_ids": c["target_sae_ids"]}

        def void_at_b(ids: list[str]) -> None:
            try:
                peer_http.post(f"{peer_url}/relay/v1/void", json={"key_ids": ids}, timeout=3)
            except Exception:  # noqa: BLE001
                pass

        def send_ack(url: str, ack: dict) -> None:
            try:
                relay_http.post(url, json=[ack], timeout=3)
            except Exception as e:  # noqa: BLE001
                log.warning("[%s] ack callback failed: %s", kme_id, type(e).__name__)

        @app.get("/kmapi/versions")
        def versions_y():
            return jsonify({"versions": [{"version": "v1", "capabilities": ["synchronous_mode"]}]})

        @app.get("/kmapi/v1/relay_status")
        def relay_status():  # extension (not in GS QKD 020): relay capacity for KME-A's status
            if not caller_ok("kme-a"):
                return _problem(401, "Unauthorized")
            return jsonify({"target_sae_id": request.args.get("target_sae_id"),
                            "available": storage.stored_count(r, RELAY_LINK) // 2})

        @app.post("/kmapi/v1/ext_keys")
        def ext_keys():
            if not caller_ok("kme-a"):
                return _problem(401, "Unauthorized", "client certificate is not a known peer KME")
            c = request.get_json(silent=True)
            if not isinstance(c, dict) or not c.get("keys") or not c.get("target_sae_ids") \
                    or not isinstance(c.get("initiator_sae_id"), str) or len(c["initiator_sae_id"]) > 64:
                return _problem(400, "Bad Request", "malformed ext_key_container")
            if c.get("extension_mandatory"):
                return _problem(400, "Bad Request", "unsupported mandatory extension")
            if any(t != slave_sae for t in c["target_sae_ids"]):
                return _problem(400, "Bad Request", "target_SAE_ID not reachable from this KME")
            if any(len(base64.b64decode(k.get("value", ""))) * 8 != key_size or not k.get("key_id")
                   for k in c["keys"]):
                return _problem(400, "Bad Request", "key_id/value missing or wrong size")
            if storage.stored_count(r, RELAY_LINK) < 2 * len(c["keys"]) * len(c["target_sae_ids"]):
                return _problem(503, "Service Unavailable", "not enough key material on the onward link")
            cb = c.get("ack_callback_url")
            if cb:   # asynchronous mode (mandatory in GS QKD 020): 202 now, ack later
                threading.Thread(target=lambda: send_ack(cb, do_relay(c)), daemon=True).start()
                return "", 202
            return jsonify([do_relay(c)])   # synchronous mode

        @app.post("/kmapi/v1/ext_keys/void")
        def ext_keys_void():
            if not caller_ok("kme-a"):
                return _problem(401, "Unauthorized")
            v = request.get_json(silent=True) or {}
            ids = v.get("key_ids", [])
            if not ids and not v.get("all_confirmation"):
                return _problem(400, "Bad Request", "key_ids empty and all_confirmation not set")
            void_at_b(ids)
            ack = {"key_id_container": [{"key_id": i} for i in ids], "ack_status": "voided",
                   "initiator_sae_id": v.get("initiator_sae_id"), "target_sae_ids": v.get("target_sae_ids", [])}
            if v.get("ack_callback_url"):
                threading.Thread(target=lambda: send_ack(v["ack_callback_url"], ack), daemon=True).start()
                return "", 202
            return jsonify([ack])

    return app


def main():  # pragma: no cover - container entry point
    """Environment:
    KME_ROLE (A|B|Y), REDIS_URL, MASTER_SAE_ID, SLAVE_SAE_ID, KME_POOL_SIZE, PORT,
    PKI_DIR + KME_TLS=1 (HTTPS with mutual TLS; certificate <pki>/kme-<role>.crt),
    RELAY_URL + ACK_URL (role A, multi-domain), PEER_URL (role Y: KME-B's URL)."""
    import redis

    from ..tls import client_session, server_context

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    role = os.environ["KME_ROLE"].upper()
    pki = os.environ.get("PKI_DIR", "/pki")
    tls = os.environ.get("KME_TLS", "0") == "1"
    me = f"kme-{role.lower()}"
    http = client_session(f"{pki}/{me}.crt", f"{pki}/{me}.key", f"{pki}/ca.crt") if tls else None
    app = create_app(role, redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0")),
                     os.environ.get("MASTER_SAE_ID", "client-sae"), os.environ.get("SLAVE_SAE_ID", "server-sae"),
                     open(f"{pki}/ca.crt", "rb").read() if os.path.exists(f"{pki}/ca.crt") else None,
                     max_keys=int(os.environ.get("KME_POOL_SIZE", "10")), mtls=tls,
                     relay_url=os.environ.get("RELAY_URL") or None, relay_http=http,
                     ack_url=os.environ.get("ACK_URL"), peer_http=http, peer_url=os.environ.get("PEER_URL"))
    ctx = server_context(f"{pki}/{me}.crt", f"{pki}/{me}.key", f"{pki}/ca.crt") if tls else None
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8443" if tls else "8080")), ssl_context=ctx,
            threaded=True)


if __name__ == "__main__":
    main()
