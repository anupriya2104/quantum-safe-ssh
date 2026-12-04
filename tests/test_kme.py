"""ETSI GS QKD 014 KME behaviour and KME-B's challenge-response authentication."""
import base64
import datetime as dt

import fakeredis
import pytest
from cryptography.hazmat.primitives import serialization as s

from qssh.etsi014 import challenge_message
from qssh.kme import storage
from qssh.kme.app import create_app
from qssh.pki import issue, make_ca, sign_challenge
from qssh.qkd_link import run as run_link

M, S = "client-sae", "server-sae"
LINK = storage.link_id(M, S)
PEM = s.Encoding.PEM


@pytest.fixture(scope="module")
def pki():
    ca_key, ca = make_ca()
    srv_key, srv = issue(ca_key, ca, S)
    cli_key, cli = issue(ca_key, ca, M)
    old_key, old = issue(ca_key, ca, S, days=1, not_before=dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc))
    rogue_ca_key, rogue_ca = make_ca()
    rogue_key, rogue = issue(rogue_ca_key, rogue_ca, S)
    return dict(ca=ca, srv=(srv_key, srv), cli=(cli_key, cli), old=(old_key, old), rogue=(rogue_key, rogue))


@pytest.fixture
def kmes(pki):
    server = fakeredis.FakeServer()
    r = fakeredis.FakeRedis(server=server)
    a = create_app("A", fakeredis.FakeRedis(server=server), M, S, max_keys=10).test_client()
    b = create_app("B", fakeredis.FakeRedis(server=server), M, S, ca_cert_pem=pki["ca"].public_bytes(PEM),
                   max_keys=10).test_client()
    storage.fill(r, LINK, 3)
    return r, a, b


def _fetch(b, key_id, key, cert, challenge=None, sign_ids=None, sae=S):
    c = challenge or b.get(f"/api/v1/keys/challenge?SAE_ID={S}").get_json()["challenge"]
    sig = sign_challenge(key, challenge_message(c, M, S, sign_ids or [key_id]))
    return b.post(f"/api/v1/keys/{M}/dec_keys", json={
        "key_IDs": [{"key_ID": key_id}], "slave_SAE_ID": sae, "challenge": c,
        "signature": base64.b64encode(sig).decode(), "certificate": cert.public_bytes(PEM).decode()})


def test_status_fields(kmes):
    _, a, _ = kmes
    st = a.get(f"/api/v1/keys/{S}/status").get_json()
    assert st["stored_key_count"] == 3 and st["key_size"] == 256 and st["max_key_count"] == 10
    assert st["master_SAE_ID"] == M and st["slave_SAE_ID"] == S
    assert a.get("/api/v1/keys/someone-else/status").status_code == 400


def test_enc_keys_validation_and_empty_pool(kmes):
    _, a, _ = kmes
    assert a.post(f"/api/v1/keys/{S}/enc_keys", json={"number": 2}).status_code == 400
    assert a.post(f"/api/v1/keys/{S}/enc_keys", json={"size": 128}).status_code == 400
    ids = [a.post(f"/api/v1/keys/{S}/enc_keys", json={}).get_json()["keys"][0]["key_ID"] for _ in range(3)]
    assert len(set(ids)) == 3
    assert a.post(f"/api/v1/keys/{S}/enc_keys", json={}).status_code == 503


def test_both_sides_get_the_same_key_once(kmes, pki):
    _, a, b = kmes
    k = a.post(f"/api/v1/keys/{S}/enc_keys", json={"number": 1, "size": 256}).get_json()["keys"][0]
    r1 = _fetch(b, k["key_ID"], *pki["srv"])
    assert r1.status_code == 200 and r1.get_json()["keys"][0]["key"] == k["key"]
    assert len(base64.b64decode(k["key"])) == 32
    r2 = _fetch(b, k["key_ID"], *pki["srv"])          # replay: key already deleted
    assert r2.status_code == 400


@pytest.mark.parametrize("who,expect", [("rogue", "trusted CA"), ("cli", "registered slave"), ("old", "expired")])
def test_kme_b_rejects_bad_certificates(kmes, pki, who, expect):
    _, a, b = kmes
    kid = a.post(f"/api/v1/keys/{S}/enc_keys", json={}).get_json()["keys"][0]["key_ID"]
    r = _fetch(b, kid, *pki[who])
    assert r.status_code == 401 and expect in r.get_json()["message"]


def test_kme_b_rejects_bad_or_reused_challenge(kmes, pki):
    _, a, b = kmes
    kid = a.post(f"/api/v1/keys/{S}/enc_keys", json={}).get_json()["keys"][0]["key_ID"]
    assert _fetch(b, kid, *pki["srv"], challenge="bm90LWEtY2hhbGxlbmdl").status_code == 401
    c = b.get(f"/api/v1/keys/challenge?SAE_ID={S}").get_json()["challenge"]
    assert _fetch(b, kid, *pki["srv"], challenge=c, sign_ids=["another-key-id"]).status_code == 401  # bad sig
    assert _fetch(b, kid, *pki["srv"], challenge=c).status_code == 401  # challenge already consumed
    assert _fetch(b, kid, *pki["srv"]).status_code == 200              # fresh challenge works
    assert b.get("/api/v1/keys/challenge?SAE_ID=intruder").status_code == 400


def test_storage_fifo_and_link_generator():
    r = fakeredis.FakeRedis()
    first = storage.add_key(r, LINK)
    storage.add_key(r, LINK)
    assert storage.pop_for_master(r, LINK)[0] == first   # oldest key first
    assert storage.take_for_slave(r, LINK, first) is not None
    assert storage.take_for_slave(r, LINK, first) is None  # one-time
    run_link(r, M, S, interval_s=0, pool=4, max_iter=10)
    assert storage.stored_count(r, LINK) == 4             # generator stops at the pool size


def test_kme_b_table_7_3_missing_fields_and_unknown_key(kmes, pki):
    """Report Table 7.3: no challenge-response fields -> 401; unknown key ID -> 400."""
    _, a, b = kmes
    kid = a.post(f"/api/v1/keys/{S}/enc_keys", json={}).get_json()["keys"][0]["key_ID"]
    bare = b.post(f"/api/v1/keys/{M}/dec_keys", json={"key_IDs": [{"key_ID": kid}]})
    assert bare.status_code == 401
    assert _fetch(b, "00000000-0000-0000-0000-000000000000", *pki["srv"]).status_code == 400
    assert _fetch(b, kid, *pki["srv"]).status_code == 200    # the real key is still intact
