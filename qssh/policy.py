"""Crypto-agile key-exchange selection, run by the client before SSH_MSG_KEXINIT.

  1. Ask KME-A for the link status (short timeout, default 1 s).
  2. If it answers and holds at least `theta` keys, offer QKD first:
         qkd-etsi014-sha256, mlkem768x25519-sha256
     otherwise offer only the post-quantum hybrid:
         mlkem768x25519-sha256
  3. Never offer a classical-only method, so the session is always quantum-safe or fails.

Keeping a margin (theta >= 2) avoids offering QKD and then finding the pool empty because
another session took the last key between the status check and enc_keys.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from .etsi014 import KMEError, MasterSAE
from .kex_qkd import NAME as QKD

MLKEM = "mlkem768x25519-sha256"
QUANTUM_SAFE = (QKD, MLKEM)
log = logging.getLogger("qssh.policy")


@dataclass
class Decision:
    kex: tuple[str, ...]
    reason: str
    stored_keys: int | None = None


def choose_kex(master: MasterSAE | None, slave_sae_id: str, theta: int = 2, timeout_s: float = 1.0) -> Decision:
    if master is None:
        return Decision((MLKEM,), "no KME configured")
    try:
        st = master.status(slave_sae_id, timeout=timeout_s)
    except (KMEError, OSError, ValueError) as e:
        log.info("[client] KME-A unreachable (%s) -> fallback %s", type(e).__name__, MLKEM)
        return Decision((MLKEM,), f"KME-A unreachable: {type(e).__name__}")
    n = int(st.get("stored_key_count", 0))
    if n >= theta:
        log.info("[client] KME-A stored_key_count: %d >= theta %d -> offer %s", n, theta, QKD)
        return Decision((QKD, MLKEM), f"stored keys {n} >= theta {theta}", n)
    log.info("[client] KME-A stored_key_count: %d < theta %d -> fallback %s", n, theta, MLKEM)
    return Decision((MLKEM,), f"stored keys {n} < theta {theta}", n)
