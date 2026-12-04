"""Quantum-safe SSH client (master SAE).

    python -m qssh.ssh_client [command]     (configured by environment variables, see README)

1. policy.choose_kex() asks KME-A for its status and decides what to offer in KEXINIT.
2. Handshake. If QKD was negotiated but the key could not be used (e.g. KME-B refused it),
   the client reconnects once offering only mlkem768x25519-sha256, so the session is still
   quantum-safe. It never retries with a classical method.
3. The server's host key is checked against a pinned known_hosts entry before authenticating.
"""
from __future__ import annotations

import logging
import os
import socket
import sys
import time
from dataclasses import dataclass, replace
from typing import Callable

import paramiko

from . import register
from .etsi014 import MasterSAE
from .kex_qkd import NAME as QKD
from .kex_qkd import QKDConfig
from .policy import MLKEM, Decision, choose_kex
from .ssh_server import kex_name

log = logging.getLogger("qssh.client")
register()


class HostKeyMismatch(paramiko.SSHException):
    pass


@dataclass
class Connection:
    transport: paramiko.Transport
    kex: str
    decision: Decision
    retried: bool
    timings: dict

    def run(self, command: str, timeout: float = 10) -> str:
        chan = self.transport.open_session(timeout=timeout)
        chan.settimeout(timeout)
        chan.exec_command(command)
        out = b""
        while True:
            data = chan.recv(4096)
            if not data:
                break
            out += data
        chan.close()
        return out.decode().strip()

    def close(self):
        self.transport.close()


def _handshake(host, port, kex, cfg, known_host_key, user, password, timeout):
    sock = socket.create_connection((host, port), timeout=timeout)
    t = paramiko.Transport(sock)
    t.qkd_config = cfg
    t.get_security_options().kex = kex
    try:
        t.start_client(timeout=timeout)
        server_key = t.get_remote_server_key()
        if known_host_key is not None and (server_key.get_name(), server_key.asbytes()) != \
                (known_host_key.get_name(), known_host_key.asbytes()):
            raise HostKeyMismatch("server host key does not match known_hosts")
        t.auth_password(user, password)
        return t
    except BaseException:
        t.close()
        raise


def connect(host: str, port: int, user: str, password: str, master: MasterSAE | None, master_sae_id: str,
            slave_sae_id: str, known_host_key: paramiko.PKey | None, theta: int = 2,
            status_timeout_s: float = 1.0, timeout: float = 15,
            kex_override: tuple[str, ...] | None = None) -> Connection:
    """`kex_override` bypasses the policy. Only the benchmark uses it, to measure a classical
    baseline; normal use never offers anything but the quantum-safe methods."""
    t0 = time.perf_counter()
    decision = (Decision(kex_override, "override (benchmark)") if kex_override
                else choose_kex(master, slave_sae_id, theta, status_timeout_s))
    t_policy = time.perf_counter()
    cfg = QKDConfig(master_sae_id, slave_sae_id, master=master)
    log.info("[client] Offering key exchange: %s (%s)", ", ".join(decision.kex), decision.reason)
    try:
        t = _handshake(host, port, decision.kex, cfg, known_host_key, user, password, timeout)
        retried = False
    except HostKeyMismatch:
        raise
    except (paramiko.SSHException, EOFError, OSError) as e:
        if QKD not in decision.kex:
            raise
        log.warning("[client] QKD handshake failed (%s) -> retrying with %s only", e, MLKEM)
        t = _handshake(host, port, (MLKEM,), cfg, known_host_key, user, password, timeout)
        retried = True
    t_end = time.perf_counter()
    name = kex_name(t)
    log.info("[client] Key Exchange Negotiated: %s", name)
    timings = {"policy_ms": (t_policy - t0) * 1000, "connect_ms": (t_end - t_policy) * 1000,
               "total_ms": (t_end - t0) * 1000, **getattr(t, "qkd_timing", {})}
    return Connection(t, name, decision, retried, timings)


def resolve_slave_sae_id(explicit: str | None, prompt: Callable[[], str] | None,
                         default: str | None) -> str:
    """Target SAE: the explicit argument, else the prompt function (e.g. `input`), else the
    configuration (report section 6.2)."""
    for source in (explicit, prompt() if prompt and not explicit else None, default):
        if source and source.strip():
            return source.strip()
    raise ValueError("no slave SAE ID: pass slave_sae_id, a prompt function or set it in the QKD config")


def connect_with_config(host: str, port: int, user: str, password: str, qkd_config: QKDConfig,
                        known_host_key: paramiko.PKey | None, slave_sae_id: str | None = None,
                        prompt: Callable[[], str] | None = None, timeout: float = 15) -> Connection:
    """Drop-in entry point (requirement R5): an application only passes a QKDConfig.
    The master SAE ID defaults to the SSH user name, as in the report."""
    cfg = replace(qkd_config, master_sae_id=qkd_config.master_sae_id or user,
                  slave_sae_id=resolve_slave_sae_id(slave_sae_id, prompt, qkd_config.slave_sae_id))
    master = cfg.build_master() if cfg.kme_url or cfg.master else None
    return connect(host, port, user, password, master, cfg.master_sae_id, cfg.slave_sae_id, known_host_key,
                   theta=cfg.theta, status_timeout_s=cfg.status_timeout_s, timeout=timeout)


def load_known_host(path: str, host: str, port: int) -> paramiko.PKey | None:
    hk = paramiko.HostKeys(path)
    entry = hk.lookup(f"[{host}]:{port}") or hk.lookup(host)
    return next(iter(entry.values())) if entry else None


def main():  # pragma: no cover - container entry point
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    host, port = os.environ.get("SSH_HOST", "ssh-server"), int(os.environ.get("SSH_PORT", "2222"))
    pki = os.environ.get("PKI_DIR", "/pki")
    from .tls import client_session
    tls = os.environ.get("KME_TLS", "0") == "1"
    http = client_session(f"{pki}/client-sae.crt", f"{pki}/client-sae.key", f"{pki}/ca.crt") if tls else None
    master = MasterSAE(os.environ.get("KME_A_URL", "https://kme-a:8443" if tls else "http://kme-a:8080"),
                       os.environ.get("MASTER_SAE_ID", "client-sae"), session=http)
    known = load_known_host(f"{pki}/known_hosts", host, port)
    if known is None:
        sys.exit("host key for the server is not in known_hosts")
    c = connect(host, port, os.environ.get("SSH_USER", "alice"), os.environ.get("SSH_PASSWORD", "quantum"), master,
                os.environ.get("MASTER_SAE_ID", "client-sae"), os.environ.get("SLAVE_SAE_ID", "server-sae"), known,
                theta=int(os.environ.get("QKD_MIN_AVAILABLE_KEYS", "2")))
    server_view = c.run("kex")
    print(c.run(" ".join(sys.argv[1:]) or "echo hello from a quantum-safe SSH session"))
    if server_view == c.kex:
        log.info("[client] %s SSH Session Verification OK (both sides report %s)",
                 "QKD" if c.kex == QKD else "PQC", c.kex)
    else:
        log.error("[client] verification FAILED: client %s, server %s", c.kex, server_view)
        sys.exit(1)
    c.close()


if __name__ == "__main__":
    main()
