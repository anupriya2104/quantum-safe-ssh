"""In-process testbed: fakeredis + both KMEs on real HTTP ports + the SSH server. No Docker needed."""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from pathlib import Path

import fakeredis
from werkzeug.serving import make_server

from qssh.etsi014 import MasterSAE, SlaveSAE
from qssh.kme import storage
from qssh.kme.app import create_app
from qssh.pki import build
from qssh.ssh_client import connect, load_known_host
from qssh.ssh_server import QSSHServer

M, S = "client-sae", "server-sae"
LINK = storage.link_id(M, S)


class _Srv(threading.Thread):
    def __init__(self, app):
        super().__init__(daemon=True)
        self.s = make_server("127.0.0.1", 0, app, threaded=True)
        self.url = f"http://127.0.0.1:{self.s.server_port}"

    def run(self):
        self.s.serve_forever()

    def stop(self):
        self.s.shutdown()


@dataclass
class Testbed:
    pki: Path
    r: object
    kme_a: _Srv
    kme_b: _Srv
    ssh: QSSHServer
    port: int

    def master(self, url=None):
        return MasterSAE(url or self.kme_a.url, M, timeout=2)

    def connect(self, theta=2, master="default", **kw):
        m = self.master() if master == "default" else master
        return connect("127.0.0.1", self.port, "alice", "quantum", m, M, S,
                       load_known_host(str(self.pki / "known_hosts"), "127.0.0.1", 2222), theta=theta,
                       status_timeout_s=1.0, **kw)

    def stop(self):
        self.ssh.close(); self.kme_a.stop(); self.kme_b.stop()


def start(tmp: Path, pool: int = 10, server_kex=None, slave=None) -> Testbed:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    build(tmp)
    server = fakeredis.FakeServer()
    r = fakeredis.FakeRedis(server=server)
    ca = (tmp / "ca.crt").read_bytes()
    a = _Srv(create_app("A", fakeredis.FakeRedis(server=server), M, S, max_keys=10)); a.start()
    b = _Srv(create_app("B", fakeredis.FakeRedis(server=server), M, S, ca_cert_pem=ca, max_keys=10)); b.start()
    storage.fill(r, LINK, pool)
    slave = slave or SlaveSAE(b.url, S, (tmp / "server-sae.crt").read_bytes(), (tmp / "server-sae.key").read_bytes())
    kw = {"kex": server_kex} if server_kex else {}
    srv = QSSHServer(str(tmp / "ssh_host_ed25519_key"), slave, M, S, "alice", "quantum", **kw)
    ready = threading.Event()
    threading.Thread(target=srv.serve, kwargs={"host": "127.0.0.1", "port": 0, "ready": ready}, daemon=True).start()
    ready.wait(5)
    return Testbed(tmp, r, a, b, srv, srv.port)
