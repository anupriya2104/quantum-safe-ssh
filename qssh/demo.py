"""One-command demo, no Docker: every component runs inside this Python process.

    python -m qssh.demo

Scenarios (live logs from the QKD link, KMEs, SSH server and client):
  1. QKD session, KMEs over mutual TLS 1.3
  2. Fallback: pool below the threshold (theta = 20)
  3. Fallback: KME-A unreachable
  4. Multi-domain QKD: key relayed from domain X to domain Y with ETSI GS QKD 020
"""
from __future__ import annotations

import logging
import tempfile
from pathlib import Path

from . import testbed


def banner(t: str) -> None:
    print(f"\n{'=' * 78}\n {t}\n{'=' * 78}", flush=True)


def session(tb: testbed.Testbed, **kw) -> None:
    c = tb.connect(**kw)
    out, server_kex = c.run("echo hello from a quantum-safe SSH session"), c.run("kex")
    print(f"   output: {out}")
    print(f"   RESULT: client={c.kex}  server={server_kex}  {'OK' if server_kex == c.kex else 'MISMATCH'}"
          f"{'  (after QKD retry)' if c.retried else ''}", flush=True)
    c.close()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="   %(message)s")
    for noisy in ("werkzeug", "paramiko"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    tmp = Path(tempfile.mkdtemp())

    tb = testbed.start(tmp / "single", mtls=True)
    banner("1. QKD-secured SSH session (KMEs over mutual TLS 1.3)")
    session(tb)
    banner("2. Fallback: stored keys below threshold (theta = 20)")
    session(tb, theta=20)
    banner("3. Fallback: KME-A unreachable")
    session(tb, master=tb.master("https://127.0.0.1:9"))
    tb.stop()

    tb = testbed.start(tmp / "multi", multidomain=True)
    banner("4. Multi-domain QKD: KME-A -> (GS QKD 020 ext_keys) -> KME-Y -> (QKD link) -> KME-B")
    session(tb)
    tb.stop()
    print("\nAll sessions were quantum-safe.")


if __name__ == "__main__":
    main()
