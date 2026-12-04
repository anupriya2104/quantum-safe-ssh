"""In-process testbed: fakeredis + KMEs on real HTTP(S) ports + the SSH server. No Docker needed.
Used by the tests, the benchmark (qssh.bench) and the no-Docker demo (qssh.demo).

    start(tmp)                        single domain, plain HTTP (Phase 2 set-up)
    start(tmp, mtls=True)             single domain, HTTPS + mutual TLS 1.3
    start(tmp, multidomain=True)      client in domain X, server in domain Y, GS QKD 020 relay
                                      through KME-Y (always with mutual TLS)
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from pathlib import Path

import fakeredis
from werkzeug.serving import make_server

from qssh.etsi014 import MasterSAE, SlaveSAE
from qssh.kme import storage
from qssh.kme.app import RELAY_LINK, create_app
from qssh.pki import build
from qssh.ssh_client import connect, load_known_host
from qssh.ssh_server import QSSHServer
from qssh.tls import client_session, server_context

M, S = "client-sae", "server-sae"
LINK = storage.link_id(M, S)


class _Srv(threading.Thread):
    def __init__(self, app, ctx=None, port=0):
        super().__init__(daemon=True)
        self.s = make_server("127.0.0.1", port, app, threaded=True, ssl_context=ctx)
        self.url = f"{'https' if ctx else 'http'}://127.0.0.1:{self.s.server_port}"

    def run(self):
        self.s.serve_forever()

    def stop(self):
        self.s.shutdown()
        self.s.server_close()   # release the port: on Windows a shut-down but open socket makes clients hang


@dataclass
class Testbed:
    pki: Path
    r: object
    kme_a: _Srv
    kme_b: _Srv
    ssh: QSSHServer
    port: int
    mtls: bool = False
    kme_y: _Srv | None = None
    extra: list = field(default_factory=list)

    def session(self, name):
        p = self.pki
        return client_session(p / f"{name}.crt", p / f"{name}.key", p / "ca.crt")

    def master(self, url=None):
        return MasterSAE(url or self.kme_a.url, M, timeout=3, session=self.session(M) if self.mtls else None)

    def connect(self, theta=2, master="default", **kw):
        m = self.master() if master == "default" else master
        return connect("127.0.0.1", self.port, "alice", "quantum", m, M, S,
                       load_known_host(str(self.pki / "known_hosts"), "127.0.0.1", 2222), theta=theta,
                       status_timeout_s=1.0, **kw)

    def stop(self):
        self.ssh.close()
        for s in [self.kme_a, self.kme_b, self.kme_y, *self.extra]:
            if s:
                s.stop()


def _ctx(pki, name, mtls):
    return server_context(pki / f"{name}.crt", pki / f"{name}.key", pki / "ca.crt") if mtls else None


def start(tmp: Path, pool: int = 10, server_kex=None, slave=None, mtls: bool = False,
          multidomain: bool = False, relay_pool: int = 20, ack_timeout_s: float = 3.0) -> Testbed:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    logging.getLogger("werkzeug").setLevel(logging.WARNING)   # no per-request access log
    build(tmp)
    mtls = mtls or multidomain
    fake = fakeredis.FakeServer()
    r = fakeredis.FakeRedis(server=fake)
    ca = (tmp / "ca.crt").read_bytes()
    sess = (lambda n: client_session(tmp / f"{n}.crt", tmp / f"{n}.key", tmp / "ca.crt")) if mtls else (lambda n: None)

    kme_y = None
    if multidomain:
        # build B and Y first: A needs Y's URL, Y needs A's ack URL (A's port is reserved below)
        b = _Srv(create_app("B", fakeredis.FakeRedis(server=fake), M, S, ca_cert_pem=ca, mtls=True,
                            kme_id="KME-B"), _ctx(tmp, "kme-b", True)); b.start()
        a_placeholder = _Srv(lambda e, s: None, _ctx(tmp, "kme-a", True))
        a_port = a_placeholder.s.server_port
        a_placeholder.s.server_close()
        kme_y = _Srv(create_app("Y", fakeredis.FakeRedis(server=fake), M, S, ca_cert_pem=ca, mtls=True,
                                kme_id="KME-Y", relay_http=sess("kme-y"), peer_http=sess("kme-y"),
                                peer_url=b.url), _ctx(tmp, "kme-y", True)); kme_y.start()
        a = _Srv(create_app("A", fakeredis.FakeRedis(server=fake), M, S, mtls=True, kme_id="KME-A",
                            relay_url=kme_y.url, relay_http=sess("kme-a"),
                            ack_url=f"https://127.0.0.1:{a_port}/kmapi/v1/ext_keys/ack",
                            ack_timeout_s=ack_timeout_s), _ctx(tmp, "kme-a", True), port=a_port); a.start()
        storage.fill(r, RELAY_LINK, relay_pool)
    else:
        a = _Srv(create_app("A", fakeredis.FakeRedis(server=fake), M, S, max_keys=10, mtls=mtls),
                 _ctx(tmp, "kme-a", mtls)); a.start()
        b = _Srv(create_app("B", fakeredis.FakeRedis(server=fake), M, S, ca_cert_pem=ca, max_keys=10, mtls=mtls),
                 _ctx(tmp, "kme-b", mtls)); b.start()
        storage.fill(r, LINK, pool)
    slave = slave or SlaveSAE(b.url, S, (tmp / "server-sae.crt").read_bytes(), (tmp / "server-sae.key").read_bytes(),
                              session=sess(S))
    kw = {"kex": server_kex} if server_kex else {}
    srv = QSSHServer(str(tmp / "ssh_host_ed25519_key"), slave, M, S, "alice", "quantum", **kw)
    ready = threading.Event()
    threading.Thread(target=srv.serve, kwargs={"host": "127.0.0.1", "port": 0, "ready": ready}, daemon=True).start()
    ready.wait(5)
    return Testbed(tmp, r, a, b, srv, srv.port, mtls, kme_y)
