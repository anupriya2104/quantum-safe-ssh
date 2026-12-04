"""Checks that the code follows the Phase 1-2 report: Table 5.2 (message fields),
Equation (5.1) (exchange hash with the server nonce N_S), section 6.3 (QKDConfig) and
the slave SAE ID resolution of section 6.2 (Table 7.1)."""
import pytest

import harness
from qssh.kex_qkd import KexQKD, QKDConfig
from qssh.ssh_client import connect_with_config, load_known_host, resolve_slave_sae_id


@pytest.fixture
def tb(tmp_path):
    t = harness.start(tmp_path)
    yield t
    t.stop()


def test_config_file_save_and_load(tmp_path):
    cfg = QKDConfig("client-sae", "server-sae", kme_url="https://kme-a:8443", theta=3,
                    tls_cert="/pki/client-sae.crt", tls_key="/pki/client-sae.key", ca_cert="/pki/ca.crt")
    cfg.save(tmp_path / "qkd.json")
    back = QKDConfig.load(tmp_path / "qkd.json")
    assert back.to_dict() == cfg.to_dict()
    assert back.theta == 3 and back.key_size == 256


def test_config_from_env_and_unknown_fields():
    cfg = QKDConfig.from_env({"QKD_MASTER_SAE_ID": "client-sae", "QKD_SLAVE_SAE_ID": "server-sae",
                              "QKD_KME_URL": "http://kme-a:8080", "QKD_THETA": "5", "QKD_TIMEOUT_S": "0.5",
                              "UNRELATED": "x"})
    assert (cfg.master_sae_id, cfg.theta, cfg.timeout_s) == ("client-sae", 5, 0.5)
    with pytest.raises(ValueError):
        QKDConfig.from_dict({"kme_url": "x", "typo_field": 1})


def test_slave_sae_id_resolution_order():
    assert resolve_slave_sae_id("arg-sae", lambda: "prompt-sae", "cfg-sae") == "arg-sae"
    assert resolve_slave_sae_id(None, lambda: "prompt-sae", "cfg-sae") == "prompt-sae"
    assert resolve_slave_sae_id(None, lambda: "  ", "cfg-sae") == "cfg-sae"
    assert resolve_slave_sae_id(None, None, "cfg-sae") == "cfg-sae"
    with pytest.raises(ValueError):
        resolve_slave_sae_id(None, None, None)


def _known(tb):
    return load_known_host(str(tb.pki / "known_hosts"), "127.0.0.1", 2222)


def test_connect_with_config_only(tb):
    """Requirement R5: the application passes configuration only."""
    cfg = QKDConfig("client-sae", None, kme_url=tb.kme_a.url)
    c = connect_with_config("127.0.0.1", tb.port, "alice", "quantum", cfg, _known(tb),
                            prompt=lambda: "server-sae")
    assert c.kex == "qkd-etsi014-sha256" and c.run("kex") == "qkd-etsi014-sha256"
    c.close()


def test_master_sae_id_defaults_to_ssh_user(tb):
    """With no master SAE ID configured the SSH user name is used. KME-A does not know
    'alice' as a master SAE, so it refuses the key and the client stays quantum-safe."""
    cfg = QKDConfig(None, "server-sae", kme_url=tb.kme_a.url)
    c = connect_with_config("127.0.0.1", tb.port, "alice", "quantum", cfg, _known(tb))
    assert c.kex == "mlkem768x25519-sha256" and c.retried
    c.close()


def test_server_nonce_is_in_the_exchange_hash(tb, monkeypatch):
    """Equation (5.1): both sides hash the same 32-byte N_S, and N_S differs per session."""
    seen = []
    orig = KexQKD._exchange_hash

    def spy(self, *a):
        seen.append((self.transport.server_mode, a[6]))
        return orig(self, *a)
    monkeypatch.setattr(KexQKD, "_exchange_hash", spy)
    for _ in range(2):
        c = tb.connect()
        assert c.kex == "qkd-etsi014-sha256"
        c.close()
    nonces = [n for _, n in seen]
    assert len(seen) == 4 and all(len(n) == 32 for n in nonces)
    assert nonces[0] == nonces[1] and nonces[2] == nonces[3] and nonces[0] != nonces[2]


def test_init_with_wrong_sae_ids_is_rejected(tb):
    """Table 5.2: the INIT message carries the SAE IDs; the server rejects a link it does not serve."""
    tb.ssh.master_id = "some-other-sae"
    c = tb.connect()
    assert c.kex == "mlkem768x25519-sha256" and c.retried
    c.close()
