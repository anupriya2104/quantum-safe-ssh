"""Emulated QKD link: generates matching keys for KME-A and KME-B at a fixed rate.

    REDIS_URL=redis://redis:6379/0 KEY_INTERVAL_S=5 KME_POOL_SIZE=10 python -m qssh.qkd_link

Real QKD produces key material continuously at a limited rate; this process adds one
256-bit key every KEY_INTERVAL_S seconds until the pool holds KME_POOL_SIZE keys.
"""
from __future__ import annotations

import logging
import os
import time

from .kme import storage


def run(r, master: str, slave: str, interval_s: float, pool: int, size_bits: int = 256, max_iter: int | None = None):
    log = logging.getLogger("qkd-link")
    link = storage.link_id(master, slave)
    i = 0
    while max_iter is None or i < max_iter:
        if storage.stored_count(r, link) < pool:
            kid = storage.add_key(r, link, size_bits)
            log.info("[QKD-link] new %d-bit key %s... | pool %d/%d", size_bits, kid[:8], storage.stored_count(r, link), pool)
        i += 1
        if max_iter is None or i < max_iter:
            time.sleep(interval_s)


def main():  # pragma: no cover - container entry point
    import redis

    logging.basicConfig(level=logging.INFO, format="%(message)s")
    run(redis.Redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0")),
        os.environ.get("MASTER_SAE_ID", "client-sae"), os.environ.get("SLAVE_SAE_ID", "server-sae"),
        float(os.environ.get("KEY_INTERVAL_S", "5")), int(os.environ.get("KME_POOL_SIZE", "10")))


if __name__ == "__main__":
    main()
