"""Phase 3 (mutual TLS, ETSI GS QKD 020 multi-domain relay) and Phase 4 (failure scenarios)."""
import base64
import ssl
import threading
import time

import pytest
import requests
from flask import Flask

import harness
from qssh.kme import storage
from qssh.kme.app import RELAY_LINK
from qssh.pki import issue, make_ca
from qssh.policy import QUANTUM_SAFE
from qssh.tls import client_session


# ---------------------------------------------------------------- mutual TLS
@pytest.fixture
def mtls(tmp_path):
    t = harness.start(tmp_path, mtls=True)
    yield t
    t.stop()


def _plain(ca):
    s = requests.Session(); s.trust_env = False; s.verify = str(ca)
    return s


def test_mtls_qkd_session(mtls):
    c = mtls.connect()
    assert c.kex == "qkd-etsi014-sha256" and c.run("kex") == c.kex
    c.close()


def test_mtls_rejects_client_without_certificate(mtls):
    with pytest.raises(requests.exceptions.RequestException):
        _plain(mtls.pki / "ca.crt").get(f"{mtls.kme_a.url}/api/v1/keys/server-sae/status", timeout=3)


def test_mtls_rejects_wrong_identity(mtls):
    """A valid certificate for the *server* SAE must not be able to draw keys from KME-A."""
    s = mtls.session("server-sae")
    r = s.post(f"{mtls.kme_a.url}/api/v1/keys/server-sae/enc_keys", json={}, timeout=3)
    assert r.status_code == 401


def test_mtls_rejects_certificate_from_another_ca(mtls, tmp_path):
    k, c = issue(*make_ca(), "client-sae")
    from cryptography.hazmat.primitives import serialization as ser
    (tmp_path / "rogue.crt").write_bytes(c.public_bytes(ser.Encoding.PEM))
    (tmp_path / "rogue.key").write_bytes(k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
    s = client_session(tmp_path / "rogue.crt", tmp_path / "rogue.key", mtls.pki / "ca.crt")
    with pytest.raises(requests.exceptions.RequestException):
        s.get(f"{mtls.kme_a.url}/api/v1/keys/server-sae/status", timeout=3)


def test_tls12_is_refused(mtls):
    ctx = ssl.create_default_context(cafile=str(mtls.pki / "ca.crt"))
    ctx.load_cert_chain(str(mtls.pki / "client-sae.crt"), str(mtls.pki / "client-sae.key"))
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    import socket
    port = int(mtls.kme_a.url.rsplit(":", 1)[1])
    with pytest.raises(ssl.SSLError):
        ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="127.0.0.1")


# ---------------------------------------------------------------- GS QKD 020 multi-domain
@pytest.fixture
def md(tmp_path):
    t = harness.start(tmp_path, multidomain=True)
    yield t
    t.stop()


def test_multidomain_relay_session_uses_two_link_keys(md):
    before = storage.stored_count(md.r, RELAY_LINK)
    c = md.connect()
    assert c.kex == "qkd-etsi014-sha256" and not c.retried and c.run("kex") == c.kex
    c.close()
    assert storage.stored_count(md.r, RELAY_LINK) == before - 2        # one pad + one MAC key
    assert md.r.keys("qkd:B:client-sae->server-sae:*") == []          # relayed key used once, gone


def test_multidomain_kme_y_down_means_no_qkd_offer(md):
    md.kme_y.stop()
    c = md.connect()
    assert c.kex == "mlkem768x25519-sha256" and c.decision.stored_keys == 0 and not c.retried


def test_multidomain_tampered_relay_is_voided_and_falls_back(md):
    # an attacker (or fault) changes KME-B's copies of the link keys: the MAC check fails
    for k in md.r.keys("qkd:B:kme-y->kme-b:key:*"):
        md.r.set(k, base64.b64encode(b"\x00" * 32))
    c = md.connect()
    assert c.retried and c.kex == "mlkem768x25519-sha256"
    assert md.r.keys("qkd:B:client-sae->server-sae:*") == []          # nothing usable left behind


def test_multidomain_ack_timeout_voids_key(tmp_path):
    t = harness.start(tmp_path, multidomain=True, ack_timeout_s=0.5)
    try:
        # make KME-Y's ack callback go nowhere: KME-A never hears "relayed"
        t.kme_a.s.app.view_functions["ext_keys_ack"] = lambda: ("", 200)
        c = t.connect()
        assert c.retried and c.kex == "mlkem768x25519-sha256"
        time.sleep(0.3)
        assert t.r.keys("qkd:B:client-sae->server-sae:*") == []      # voided at KME-B
    finally:
        t.stop()


def test_gs_qkd_020_api(md):
    y = md.session("kme-a")
    url = md.kme_y.url
    good_key = {"key_id": "k1", "value": base64.b64encode(b"\x01" * 32).decode()}
    base = {"keys": [good_key], "initiator_sae_id": "client-sae", "target_sae_ids": ["server-sae"]}
    assert y.get(f"{url}/kmapi/versions").json()["versions"][0]["version"] == "v1"
    r = y.post(f"{url}/kmapi/v1/ext_keys", json={"keys": []})
    assert r.status_code == 400 and r.headers["Content-Type"].startswith("application/problem+json")
    assert y.post(f"{url}/kmapi/v1/ext_keys", json={**base, "target_sae_ids": ["elsewhere"]}).status_code == 400
    assert y.post(f"{url}/kmapi/v1/ext_keys", json={**base, "extension_mandatory": {"x": 1}}).status_code == 400
    r = y.post(f"{url}/kmapi/v1/ext_keys", json=base)                  # synchronous mode
    assert r.status_code == 200 and r.json()[0]["ack_status"] == "relayed"
    assert md.r.get("qkd:B:client-sae->server-sae:key:k1") is not None
    r = y.post(f"{url}/kmapi/v1/ext_keys/void", json={"key_ids": ["k1"], "initiator_sae_id": "client-sae",
                                                      "target_sae_ids": ["server-sae"]})
    assert r.json()[0]["ack_status"] == "voided"
    assert md.r.get("qkd:B:client-sae->server-sae:key:k1") is None
    assert y.post(f"{url}/kmapi/v1/ext_keys/void", json={"key_ids": []}).status_code == 400
    assert md.session("client-sae").post(f"{url}/kmapi/v1/ext_keys", json=base).status_code == 401


# ---------------------------------------------------------------- failure scenarios (single domain)
@pytest.fixture
def tb(tmp_path):
    t = harness.start(tmp_path)
    yield t
    t.stop()


def test_kme_b_down_after_offer_still_quantum_safe(tb):
    tb.kme_b.stop()
    c = tb.connect()
    assert c.retried and c.kex == "mlkem768x25519-sha256" and c.run("echo x") == "x"


def test_slow_kme_a_times_out_quickly(tb):
    slow = Flask("slow")
    slow.get("/api/v1/keys/<s>/status")(lambda s: (time.sleep(3), "{}")[1])
    srv = harness._Srv(slow); srv.start(); tb.extra.append(srv)
    t0 = time.perf_counter()
    c = tb.connect(master=tb.master(srv.url))
    assert c.kex == "mlkem768x25519-sha256" and "Timeout" in c.decision.reason
    assert time.perf_counter() - t0 < 2.5


def test_redis_outage_falls_back(tb):
    tb.r.connection_pool.connection_kwargs["server"].connected = False
    try:
        c = tb.connect()
        assert c.kex == "mlkem768x25519-sha256"
    finally:
        tb.r.connection_pool.connection_kwargs["server"].connected = True


def test_expired_keys_are_not_counted(tb):
    while storage.pop_for_master(tb.r, harness.LINK):
        pass
    for _ in range(5):
        storage.add_key(tb.r, harness.LINK, ttl_s=1)
    assert storage.stored_count(tb.r, harness.LINK) == 5
    time.sleep(1.3)
    assert storage.stored_count(tb.r, harness.LINK) == 0
    assert tb.connect().kex == "mlkem768x25519-sha256"


def test_pool_exhaustion_under_concurrency(tmp_path):
    t = harness.start(tmp_path, pool=3)
    results, errors = [], []

    def one():
        try:
            c = t.connect()
            results.append((c.kex, c.run("echo ok")))
            c.close()
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))

    threads = [threading.Thread(target=one) for _ in range(8)]
    [th.start() for th in threads]
    [th.join(60) for th in threads]
    t.stop()
    assert not errors and len(results) == 8
    assert all(k in QUANTUM_SAFE and out == "ok" for k, out in results)
    qkd = sum(k == "qkd-etsi014-sha256" for k, _ in results)
    assert 1 <= qkd <= 3 and storage.stored_count(t.r, harness.LINK) == 3 - qkd
