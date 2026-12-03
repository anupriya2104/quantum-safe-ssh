"""SSH server (slave SAE) that accepts only quantum-safe key exchange.

    python -m qssh.ssh_server            (configured by environment variables, see README)

Offers, in order: qkd-etsi014-sha256, mlkem768x25519-sha256. A client that only speaks
classical key exchange is refused ("no acceptable kex algorithm").
Commands accepted over `exec`: `whoami`, `kex` (prints the negotiated key exchange),
`echo <text>`. It deliberately does not run a shell.
"""
from __future__ import annotations

import logging
import os
import socket
import threading
import time

import paramiko

from . import register
from .etsi014 import SlaveSAE
from .kex_qkd import QKDConfig
from .policy import QUANTUM_SAFE

log = logging.getLogger("qssh.server")
register()


def kex_name(t: paramiko.Transport) -> str:
    return getattr(t, "negotiated_kex", "unknown")


class _Iface(paramiko.ServerInterface):
    def __init__(self, user: str, password: str, transport: paramiko.Transport):
        self.user, self.password, self.t = user, password, transport

    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        ok = username == self.user and password == self.password
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        cmd = command.decode(errors="replace").strip()
        if cmd == "whoami":
            out = self.user
        elif cmd == "kex":
            out = kex_name(self.t)
        elif cmd.startswith("echo "):
            out = cmd[5:]
        else:
            out = f"unsupported command: {cmd}"

        def reply():
            # Send output, exit status and EOF, but let the client close the channel:
            # paramiko acknowledges the exec request only after this callback returns, and a
            # server-side close that overtook that acknowledgement would abort the client.
            channel.sendall((out + "\n").encode())
            channel.send_exit_status(0)
            channel.shutdown_write()

        threading.Thread(target=reply, daemon=True).start()
        return True


class QSSHServer:
    def __init__(self, host_key_path: str, slave: SlaveSAE | None, master_sae_id: str, slave_sae_id: str,
                 user: str, password: str, kex: tuple[str, ...] = QUANTUM_SAFE):
        self.host_key = paramiko.Ed25519Key.from_private_key_file(host_key_path)
        self.slave, self.master_id, self.slave_id = slave, master_sae_id, slave_sae_id
        self.user, self.password, self.kex = user, password, kex
        self._sock: socket.socket | None = None
        self.port: int | None = None
        self.sessions: list[str] = []  # negotiated kex per session, for tests and logs
        self.stats: list[dict] = []     # per session: kex and server-side KME time (benchmark)

    def handle(self, conn: socket.socket) -> None:
        t = paramiko.Transport(conn)
        t.qkd_config = QKDConfig(self.master_id, self.slave_id, slave=self.slave)
        t.add_server_key(self.host_key)
        t.get_security_options().kex = self.kex
        try:
            t.start_server(server=_Iface(self.user, self.password, t))   # returns after the key exchange
            self.stats.append({"kex": kex_name(t), **getattr(t, "qkd_timing", {})})
            channels = []  # keep references: paramiko closes a Channel when it is garbage-collected
            first = t.accept(timeout=20)
            if first is not None:
                channels.append(first)
            if t.is_active():
                name = kex_name(t)
                self.sessions.append(name)
                log.info("[server] Session established, key exchange: %s", name)
            while t.is_active():  # serve this connection's channels until the client leaves
                ch = t.accept(timeout=0.2)
                if ch is not None:
                    channels.append(ch)
        except Exception as e:  # noqa: BLE001 - one bad client must not kill the server
            log.warning("[server] handshake failed: %s", e)
        finally:
            t.close()

    def serve(self, host: str = "0.0.0.0", port: int = 2222, ready: threading.Event | None = None) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(20)
        self.port = self._sock.getsockname()[1]
        log.info("[server] listening on %s:%d, offering %s", host, self.port, ", ".join(self.kex))
        if ready:
            ready.set()
        while True:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def close(self):
        if self._sock:
            self._sock.close()


def main():  # pragma: no cover - container entry point
    from .tls import client_session

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    pki = os.environ.get("PKI_DIR", "/pki")
    tls = os.environ.get("KME_TLS", "0") == "1"
    http = client_session(f"{pki}/server-sae.crt", f"{pki}/server-sae.key", f"{pki}/ca.crt") if tls else None
    slave = SlaveSAE(os.environ.get("KME_B_URL", "https://kme-b:8443" if tls else "http://kme-b:8080"),
                     os.environ.get("SLAVE_SAE_ID", "server-sae"), open(f"{pki}/server-sae.crt", "rb").read(),
                     open(f"{pki}/server-sae.key", "rb").read(), session=http)
    QSSHServer(f"{pki}/ssh_host_ed25519_key", slave, os.environ.get("MASTER_SAE_ID", "client-sae"),
               os.environ.get("SLAVE_SAE_ID", "server-sae"), os.environ.get("SSH_USER", "alice"),
               os.environ.get("SSH_PASSWORD", "quantum")).serve(port=int(os.environ.get("SSH_PORT", "2222")))


if __name__ == "__main__":
    main()
