"""Hop-by-hop key relay across one QKD link (trusted-node relay), used inside domain Y.

KME-Y moves a 256-bit key K to KME-B over their QKD link using two fresh link keys:
  L (one-time pad):        C   = K XOR L
  M (authentication key):  tag = HMAC-SHA256(M, key_id || initiator || target || C)
Both link keys are used once and deleted on both sides. The one-time pad gives
information-theoretic confidentiality; real QKD networks authenticate with
Wegman-Carter MACs, HMAC is used here for simplicity.
"""
from __future__ import annotations

import hashlib
import hmac


def xor(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("one-time pad must be as long as the key")
    return bytes(x ^ y for x, y in zip(a, b))


def tag(mac_key: bytes, key_id: str, initiator: str, target: str, ct: bytes) -> bytes:
    msg = b"|".join([key_id.encode(), initiator.encode(), target.encode(), ct])
    return hmac.new(mac_key, msg, hashlib.sha256).digest()


def verify(mac_key: bytes, key_id: str, initiator: str, target: str, ct: bytes, t: bytes) -> bool:
    return hmac.compare_digest(tag(mac_key, key_id, initiator, target, ct), t)
