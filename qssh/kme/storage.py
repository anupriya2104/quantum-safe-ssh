"""Key pools in Redis. One Redis instance stands in for the quantum channel between the KMEs.

For a QKD link between master SAE M and slave SAE S, a real QKD system leaves the *same*
key on both KMEs. Emulation: `add_key` writes one random key under two namespaces,
  qkd:A:<link>:key:<id>   (KME-A's copy, plus a FIFO queue of ids qkd:A:<link>:queue)
  qkd:B:<link>:key:<id>   (KME-B's copy)
and each KME only ever reads its own namespace. Both copies are taken with GETDEL, so a
key can be delivered once per side and is then gone.
"""
from __future__ import annotations

import base64
import os
import uuid


def link_id(master_sae: str, slave_sae: str) -> str:
    return f"{master_sae}->{slave_sae}"


def _a(link: str, kid: str = "") -> str:
    return f"qkd:A:{link}:key:{kid}"


def _b(link: str, kid: str = "") -> str:
    return f"qkd:B:{link}:key:{kid}"


def _queue(link: str) -> str:
    return f"qkd:A:{link}:queue"


def add_key(r, link: str, size_bits: int = 256, ttl_s: int | None = None) -> str:
    kid = str(uuid.uuid4())
    val = base64.b64encode(os.urandom(size_bits // 8)).decode()
    p = r.pipeline()
    p.set(_a(link, kid), val, ex=ttl_s)
    p.set(_b(link, kid), val, ex=ttl_s)
    p.rpush(_queue(link), kid)
    p.execute()
    return kid


def stored_count(r, link: str) -> int:
    """Keys KME-A can still deliver. Ids whose key expired are pruned, so status is accurate."""
    ids = [i.decode() if isinstance(i, bytes) else i for i in r.lrange(_queue(link), 0, -1)]
    if not ids:
        return 0
    p = r.pipeline()
    for i in ids:
        p.exists(_a(link, i))
    alive = p.execute()
    dead = [i for i, ok in zip(ids, alive) if not ok]
    for i in dead:
        r.lrem(_queue(link), 0, i)
    return len(ids) - len(dead)


def fill(r, link: str, max_keys: int, size_bits: int = 256) -> int:
    """Top the pool up to max_keys; returns how many keys were added."""
    added = 0
    while stored_count(r, link) < max_keys:
        add_key(r, link, size_bits)
        added += 1
    return added


def pop_for_master(r, link: str) -> tuple[str, str] | None:
    """KME-A: oldest key in the pool, removed from KME-A's storage. (key_ID, base64 key)."""
    while True:
        kid = r.lpop(_queue(link))
        if kid is None:
            return None
        kid = kid.decode() if isinstance(kid, bytes) else kid
        val = r.getdel(_a(link, kid))
        if val is not None:  # skip ids whose key expired
            return kid, val.decode() if isinstance(val, bytes) else val


def take_for_slave(r, link: str, kid: str) -> str | None:
    """KME-B: the matching copy for a key_ID, deleted atomically (GETDEL) so it is one-time."""
    val = r.getdel(_b(link, kid))
    if val is None:
        return None
    return val.decode() if isinstance(val, bytes) else val


def put_for_slave(r, link: str, kid: str, key_b64: str, ttl_s: int | None = 300) -> None:
    """KME-B: store a key that arrived by relay (multi-domain) so dec_keys can release it."""
    r.set(_b(link, kid), key_b64, ex=ttl_s)


def delete_for_slave(r, link: str, kids: list[str]) -> int:
    """KME-B: void keys (GS QKD 020 ext_keys/void). Returns how many were present."""
    return int(sum(r.delete(_b(link, k)) for k in kids))
