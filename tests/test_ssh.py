"""End-to-end tests: real SSH handshakes against in-process KMEs (see harness.py)."""
import socket
import threading

import paramiko
import pytest

import harness
from qssh.etsi014 import SlaveSAE
from qssh.kme import storage
from qssh.ssh_client import HostKeyMismatch, connect


@pytest.fixture
def tb(tmp_path):
    t = harness.start(tmp_path)
    yield t
    t.stop()


def _cmds(c):
    return c.run("kex"), c.run("echo ok")


def test_qkd_session_uses_one_key_on_each_side(tb):
    before = storage.stored_count(tb.r, harness.LINK)
    c = tb.connect()
    assert c.kex == "qkd-etsi014-sha256" and not c.retried
    assert _cmds(c) == ("qkd-etsi014-sha256", "ok")   # server negotiated the same method
    c.close()
    assert storage.stored_count(tb.r, harness.LINK) == before - 1
    # KME-B's copies: the used one is gone, the unused ones are still there
    assert len(tb.r.keys("qkd:B:*")) == before - 1


def test_fallback_when_pool_below_threshold(tb):
    c = tb.connect(theta=20)
    assert c.kex == "mlkem768x25519-sha256" and c.decision.stored_keys == 10
    assert _cmds(c) == ("mlkem768x25519-sha256", "ok")
    assert storage.stored_count(tb.r, harness.LINK) == 10  # no key consumed


def test_fallback_when_kme_a_unreachable(tb):
    c = tb.connect(master=tb.master("http://127.0.0.1:9"))
    assert c.kex == "mlkem768x25519-sha256" and "unreachable" in c.decision.reason
    assert _cmds(c)[1] == "ok"


def test_empty_pool_after_status_check_retries_with_mlkem(tb):
    """theta=0 offers QKD even with an empty pool: enc_keys fails, client reconnects with ML-KEM."""
    while storage.pop_for_master(tb.r, harness.LINK):
        pass
    c = tb.connect(theta=0)
    assert c.retried and c.kex == "mlkem768x25519-sha256" and _cmds(c)[1] == "ok"


def test_server_cannot_get_key_client_retries_with_mlkem(tmp_path):
    """KME-B refuses the server (certificate not from the testbed CA): still a quantum-safe session."""
    from qssh.pki import issue, make_ca
    from cryptography.hazmat.primitives import serialization as s
    rogue_ca_key, rogue_ca = make_ca()
    k, crt = issue(rogue_ca_key, rogue_ca, "server-sae")
    pem = lambda x: x.public_bytes(s.Encoding.PEM)  # noqa: E731
    keypem = k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())
    t = harness.start(tmp_path)
    t.ssh.slave = SlaveSAE(t.kme_b.url, "server-sae", pem(crt), keypem)
    try:
        c = t.connect()
        assert c.retried and c.kex == "mlkem768x25519-sha256" and _cmds(c)[1] == "ok"
    finally:
        t.stop()


def test_never_downgrades_to_classical(tmp_path):
    t = harness.start(tmp_path, server_kex=("curve25519-sha256@libssh.org",))
    try:
        with pytest.raises((paramiko.SSHException, EOFError)):
            t.connect()
    finally:
        t.stop()


def test_server_refuses_classical_only_client(tb):
    sock = socket.create_connection(("127.0.0.1", tb.port))
    tr = paramiko.Transport(sock)
    tr.get_security_options().kex = ("curve25519-sha256@libssh.org", "ecdh-sha2-nistp256")
    with pytest.raises(paramiko.SSHException, match="kex"):
        tr.start_client(timeout=10)
    tr.close()


def test_host_key_pinning(tb):
    other = paramiko.RSAKey.generate(2048)
    with pytest.raises(HostKeyMismatch):
        connect("127.0.0.1", tb.port, "alice", "quantum", tb.master(), harness.M, harness.S, other)


def test_wrong_password_rejected(tb):
    with pytest.raises(paramiko.AuthenticationException):
        connect("127.0.0.1", tb.port, "alice", "wrong", tb.master(), harness.M, harness.S, None)


class _Recorder(threading.Thread):
    """TCP relay that records everything sent over the SSH connection."""

    def __init__(self, target_port):
        super().__init__(daemon=True)
        self.ls = socket.socket(); self.ls.bind(("127.0.0.1", 0)); self.ls.listen(1)
        self.port, self.target, self.data = self.ls.getsockname()[1], target_port, bytearray()

    def run(self):
        a, _ = self.ls.accept()
        b = socket.create_connection(("127.0.0.1", self.target))

        def pump(src, dst):
            try:
                while (d := src.recv(65536)):
                    self.data += d
                    dst.sendall(d)
            except OSError:
                pass
            finally:
                for s in (src, dst):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        threading.Thread(target=pump, args=(a, b), daemon=True).start()
        pump(b, a)


def test_only_key_id_crosses_the_network(tb):
    master = tb.master()
    seen = []
    orig = master.get_key
    master.get_key = lambda *a, **k: seen.append(orig(*a, **k)) or seen[-1]
    rec = _Recorder(tb.port); rec.start()
    c = connect("127.0.0.1", rec.port, "alice", "quantum", master, harness.M, harness.S, None)
    _cmds(c); c.close()
    key = seen[0]
    assert key.key_id.encode() in rec.data          # the key_ID is visible in the handshake
    assert key.key not in bytes(rec.data)           # the 256-bit key never is
    assert len(key.key) == 32


def test_rekey_takes_a_fresh_qkd_key(tb):
    c = tb.connect()
    n = storage.stored_count(tb.r, harness.LINK)
    c.transport.renegotiate_keys()
    assert c.run("echo after-rekey") == "after-rekey"
    assert storage.stored_count(tb.r, harness.LINK) == n - 1
    c.close()
