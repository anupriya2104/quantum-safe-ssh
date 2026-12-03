"""`qkd-etsi014-sha256`: an SSH key exchange whose shared secret is a QKD key.

Message flow (after both sides' SSH_MSG_KEXINIT chose this method):

  client (master SAE)                                     server (slave SAE)
  -------------------                                     ------------------
  KME-A enc_keys -> (key_ID, K)
  SSH_MSG_KEX_QKD_INIT   string key_ID      ------------>
                                                          KME-B challenge, dec_keys(key_ID) -> K
                                                          H = SHA-256(V_C || V_S || I_C || I_S || K_S || key_ID || K)
                         <------------   SSH_MSG_KEX_QKD_REPLY  string K_S, string sig_hostkey(H)
  recompute H, verify the host-key signature over H

* K is the 256-bit QKD key, encoded as an SSH string (like the hybrid ML-KEM method),
  and session keys are derived from K and H exactly as in RFC 4253 section 7.2.
* Only key_ID crosses the network. The key itself never does.
* I_C and I_S (both KEXINIT payloads) are inside H and H is signed by the server's host
  key, so an attacker who strips `qkd-etsi014-sha256` from a KEXINIT to force another
  method makes the signature check fail (standard SSH downgrade protection).
* The server authenticates with its host key as usual, so a stolen key_ID alone is useless:
  the key is released by KME-B only to the slave SAE, and only once.

Message numbers 30/31 are in the kex-method-specific range (RFC 4250 section 4.1.2).
"""
from __future__ import annotations

import hashlib
import logging
import time
from dataclasses import dataclass

from paramiko.common import byte_chr
from paramiko.message import Message
from paramiko.ssh_exception import SSHException

from .etsi014 import KMEError, MasterSAE, SlaveSAE

NAME = "qkd-etsi014-sha256"
_MSG_KEX_QKD_INIT, _MSG_KEX_QKD_REPLY = 30, 31
c_MSG_KEX_QKD_INIT, c_MSG_KEX_QKD_REPLY = byte_chr(30), byte_chr(31)
KEY_BITS = 256
log = logging.getLogger("qssh.kex")


@dataclass
class QKDConfig:
    """Attached to a paramiko Transport as `transport.qkd_config` before the handshake."""
    master_sae_id: str
    slave_sae_id: str
    master: MasterSAE | None = None   # client side
    slave: SlaveSAE | None = None     # server side


class QKDKeyUnavailable(SSHException):
    pass


class KexQKD:
    name = NAME
    hash_algo = hashlib.sha256

    def __init__(self, transport):
        self.transport = transport
        self.cfg: QKDConfig | None = getattr(transport, "qkd_config", None)
        self.key_id: str | None = None
        self.K: bytes | None = None

    @classmethod
    def is_available(cls):
        return True

    # ------------------------------------------------------------------ entry points
    def start_kex(self):
        if self.cfg is None:
            raise SSHException(f"{NAME} negotiated but transport has no qkd_config")
        if self.transport.server_mode:
            self.transport._expect_packet(_MSG_KEX_QKD_INIT)
            return
        t0 = time.perf_counter()
        try:
            k = self.cfg.master.get_key(self.cfg.slave_sae_id, KEY_BITS)
        except (KMEError, OSError) as e:
            raise QKDKeyUnavailable(f"KME-A could not deliver a key: {e}") from e
        if len(k.key) * 8 != KEY_BITS:
            raise SSHException("KME-A returned a key of the wrong size")
        self.key_id, self.K = k.key_id, k.key
        self.transport.qkd_timing = {"kme_ms": (time.perf_counter() - t0) * 1000}
        log.info("[client] Sending SSH_MSG_KEX_QKD_INIT (key_ID=%s)", k.key_id)
        m = Message()
        m.add_byte(c_MSG_KEX_QKD_INIT)
        m.add_string(k.key_id.encode())
        self.transport._send_message(m)
        self.transport._expect_packet(_MSG_KEX_QKD_REPLY)

    def parse_next(self, ptype, m):
        if self.transport.server_mode and ptype == _MSG_KEX_QKD_INIT:
            return self._parse_init(m)
        if not self.transport.server_mode and ptype == _MSG_KEX_QKD_REPLY:
            return self._parse_reply(m)
        raise SSHException(f"{NAME} asked to handle packet type {ptype}")

    # ------------------------------------------------------------------ exchange hash
    def _exchange_hash(self, v_c, v_s, i_c, i_s, k_s: bytes, key_id: bytes, K: bytes) -> bytes:
        hm = Message()
        hm.add(v_c, v_s, i_c, i_s)
        hm.add_string(k_s)
        hm.add_string(key_id)
        hm.add_string(K)
        return self.hash_algo(hm.asbytes()).digest()

    # ------------------------------------------------------------------ server side
    def _parse_init(self, m):
        key_id = m.get_string()
        try:
            kid = key_id.decode("ascii")
        except UnicodeDecodeError:
            raise SSHException("malformed key_ID")
        if not (8 <= len(kid) <= 64):
            raise SSHException("malformed key_ID")
        t0 = time.perf_counter()
        try:
            k = self.cfg.slave.get_key(self.cfg.master_sae_id, kid)
        except (KMEError, OSError) as e:
            raise QKDKeyUnavailable(f"KME-B refused key {kid[:8]}...: {e}") from e
        if len(k.key) * 8 != KEY_BITS:
            raise SSHException("KME-B returned a key of the wrong size")
        self.transport.qkd_timing = {"kme_ms": (time.perf_counter() - t0) * 1000}
        log.info("[server] Retrieved & verified quantum key (%d bits)", KEY_BITS)
        t = self.transport
        K_S = t.get_server_key().asbytes()
        H = self._exchange_hash(t.remote_version, t.local_version, t.remote_kex_init, t.local_kex_init,
                                K_S, key_id, k.key)
        t._set_K_H(k.key, H)
        sig = t.get_server_key().sign_ssh_data(H, t.host_key_type)
        r = Message()
        r.add_byte(c_MSG_KEX_QKD_REPLY)
        r.add_string(K_S)
        r.add_string(sig)
        t._send_message(r)
        t._activate_outbound()

    # ------------------------------------------------------------------ client side
    def _parse_reply(self, m):
        K_S = m.get_string()
        sig = m.get_binary()
        t = self.transport
        H = self._exchange_hash(t.local_version, t.remote_version, t.local_kex_init, t.remote_kex_init,
                                K_S, self.key_id.encode(), self.K)
        t._set_K_H(self.K, H)
        t._verify_key(K_S, sig)   # raises if the host-key signature over H is wrong
        t._activate_outbound()


def _recording(name, cls):
    def make(transport):
        transport.negotiated_kex = name   # paramiko only logs the agreed method; keep it
        return cls(transport)
    make.kex_class = cls
    return make


def register() -> None:
    """Hook into paramiko (two small changes, no edits to paramiko's source):
    1. add `qkd-etsi014-sha256` to the transport's table of key-exchange methods;
    2. record the negotiated method name on each transport (`transport.negotiated_kex`)."""
    from paramiko.transport import Transport
    if getattr(Transport, "_qssh_registered", False):
        return
    Transport._kex_info[NAME] = KexQKD
    Transport._kex_info = {n: _recording(n, getattr(c, "kex_class", c)) for n, c in Transport._kex_info.items()}
    Transport._qssh_registered = True
