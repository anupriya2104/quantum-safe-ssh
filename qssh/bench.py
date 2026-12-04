"""Performance analysis: QKD vs ML-KEM vs classical SSH handshakes.

    python -m qssh.bench --runs 30 --out results

Scenarios (all in-process on localhost, same machine, same SSH server code):
  classical          curve25519-sha256 only (baseline, not quantum-safe; benchmark only)
  mlkem              mlkem768x25519-sha256 (KME status check over HTTP decides "no QKD")
  qkd-http           qkd-etsi014-sha256, single domain, KMEs over plain HTTP (Phase 2 set-up)
  qkd-mtls           qkd-etsi014-sha256, single domain, KMEs over HTTPS + mutual TLS 1.3
  qkd-multidomain    qkd-etsi014-sha256, key relayed between domains with ETSI GS QKD 020

Per run it records:
  policy_ms    KME-A status check before KEXINIT (0 for classical)
  connect_ms   TCP + SSH key exchange + password authentication
  total_ms     policy + connect
  kme_client   time the client spent getting the key from KME-A (inside the key exchange)
  kme_server   time the server spent getting the key from KME-B (challenge + dec_keys)
  bytes        bytes on the wire until the session was authenticated (both directions)

Localhost has almost no network latency, so the numbers show computation and protocol
overhead. On a real network every KME request adds a round trip (see README).
"""
from __future__ import annotations

import argparse
import json
import logging
import platform
import socket
import statistics
import tempfile
import threading
from pathlib import Path

from . import testbed
from .ssh_client import connect, load_known_host
from .ssh_server import QSSHServer


class _Recorder(threading.Thread):
    """TCP relay counting bytes in both directions for one connection."""

    def __init__(self, target_port: int):
        super().__init__(daemon=True)
        self.ls = socket.socket(); self.ls.bind(("127.0.0.1", 0)); self.ls.listen(1)
        self.port, self.target, self.count = self.ls.getsockname()[1], target_port, 0
        self.lock = threading.Lock()

    def run(self):
        a, _ = self.ls.accept()
        b = socket.create_connection(("127.0.0.1", self.target))

        def pump(src, dst):
            try:
                while (d := src.recv(65536)):
                    with self.lock:
                        self.count += len(d)
                    dst.sendall(d)
            except OSError:
                pass
            finally:
                for s in (src, dst):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
        threading.Thread(target=pump, args=(a, b), daemon=True).start()
        pump(b, a)


def _stats(xs: list[float]) -> dict:
    xs = sorted(xs)
    if not xs:
        return {}
    return {"median": round(statistics.median(xs), 2), "mean": round(statistics.fmean(xs), 2),
            "p90": round(xs[min(len(xs) - 1, int(0.9 * (len(xs) - 1) + 0.5))], 2),
            "min": round(xs[0], 2), "n": len(xs)}


def _run(tb: testbed.Testbed, port: int, runs: int, theta: int, master, expect: str, refill,
         override: tuple[str, ...] | None = None) -> dict:
    known = load_known_host(str(tb.pki / "known_hosts"), "127.0.0.1", 2222)
    rows = []
    for i in range(runs + 3):                      # 3 warm-up runs, discarded
        refill()
        rec = _Recorder(port); rec.start()
        n_before = len(tb.ssh.stats) if tb.ssh else 0
        c = connect("127.0.0.1", rec.port, "alice", "quantum", master, testbed.M, testbed.S, known, theta=theta,
                    kex_override=override)
        with rec.lock:
            nbytes = rec.count
        c.close()
        if c.kex != expect:
            raise RuntimeError(f"expected {expect}, got {c.kex}")
        for _ in range(50):                        # server stats are appended asynchronously
            if len(tb.ssh.stats) > n_before:
                break
            threading.Event().wait(0.01)
        srv = tb.ssh.stats[-1] if len(tb.ssh.stats) > n_before else {}
        if i >= 3:
            rows.append({**c.timings, "kme_client": c.timings.get("kme_ms", 0.0),
                         "kme_server": srv.get("kme_ms", 0.0), "bytes": nbytes})
    keys = ("policy_ms", "connect_ms", "total_ms", "kme_client", "kme_server", "bytes")
    return {k: _stats([r[k] for r in rows]) for k in keys}


def run_all(runs: int = 30, tmp: Path | None = None) -> dict:
    logging.getLogger().setLevel(logging.WARNING)
    tmp = Path(tmp or tempfile.mkdtemp())
    out = {}

    # single domain, plain HTTP: classical baseline, ML-KEM fallback and QKD
    tb = testbed.start(tmp / "http")
    refill = lambda: testbed.storage.fill(tb.r, testbed.LINK, 10)  # noqa: E731
    classical = QSSHServer(str(tb.pki / "ssh_host_ed25519_key"), None, testbed.M, testbed.S, "alice", "quantum",
                           kex=("curve25519-sha256@libssh.org",))
    ready = threading.Event()
    threading.Thread(target=classical.serve, kwargs={"host": "127.0.0.1", "port": 0, "ready": ready},
                     daemon=True).start()
    ready.wait(5)
    tb_classical = testbed.Testbed(tb.pki, tb.r, tb.kme_a, tb.kme_b, classical, classical.port)
    out["classical"] = _run(tb_classical, classical.port, runs, 2, None, "curve25519-sha256@libssh.org",
                            lambda: None, override=("curve25519-sha256@libssh.org",))
    classical.close()
    out["mlkem"] = _run(tb, tb.port, runs, 10**6, tb.master(), "mlkem768x25519-sha256", refill)
    out["qkd-http"] = _run(tb, tb.port, runs, 2, tb.master(), "qkd-etsi014-sha256", refill)
    tb.stop()

    tb = testbed.start(tmp / "mtls", mtls=True)
    out["qkd-mtls"] = _run(tb, tb.port, runs, 2, tb.master(), "qkd-etsi014-sha256",
                           lambda: testbed.storage.fill(tb.r, testbed.LINK, 10))
    tb.stop()

    tb = testbed.start(tmp / "md", multidomain=True)
    out["qkd-multidomain"] = _run(tb, tb.port, runs, 2, tb.master(), "qkd-etsi014-sha256",
                                  lambda: testbed.storage.fill(tb.r, testbed.RELAY_LINK, 20))
    tb.stop()
    return out


LABELS = {"classical": "classical X25519 (baseline)", "mlkem": "ML-KEM-768+X25519",
          "qkd-http": "QKD, HTTP KMEs", "qkd-mtls": "QKD, mutual-TLS KMEs", "qkd-multidomain": "QKD, multi-domain (GS QKD 020)"}


def report_markdown(res: dict, meta: dict) -> str:
    L = [f"# Handshake benchmark ({meta['runs']} runs per scenario, localhost)", "",
         f"Machine: {meta['machine']} | Python {meta['python']}", "",
         "Median (p90) in milliseconds; bytes = on the wire until the session is authenticated.", "",
         "| scenario | total | KME status check | TCP + key exchange + auth | client KME (enc_keys) | server KME (challenge + dec_keys) | bytes |",
         "|---|---|---|---|---|---|---|"]
    for k, v in res.items():
        f = lambda m: f"{v[m]['median']:.1f} ({v[m]['p90']:.1f})"  # noqa: E731
        L.append(f"| {LABELS[k]} | {f('total_ms')} | {f('policy_ms')} | {f('connect_ms')} | {f('kme_client')} | "
                 f"{f('kme_server')} | {int(v['bytes']['median'])} |")
    return "\n".join(L) + "\n"


def plot(res: dict, path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    names = list(res)
    labels = [LABELS[n].replace(" (", "\n(").replace(", ", ",\n") for n in names]
    parts = [("policy_ms", "KME status check"), ("kme_client", "client KME (enc_keys)"),
             ("kme_server", "server KME (challenge + dec_keys)")]
    fig, ax = plt.subplots(1, 2, figsize=(13, 4.8))
    bottom = [0.0] * len(names)
    colors = ["#9db4c0", "#5c6b73", "#253237", "#c2dfe3"]
    for (key, lab), col in zip(parts, colors):
        vals = [res[n][key]["median"] for n in names]
        ax[0].bar(labels, vals, bottom=bottom, label=lab, color=col)
        bottom = [b + v for b, v in zip(bottom, vals)]
    rest = [max(0.0, res[n]["total_ms"]["median"] - b) for n, b in zip(names, bottom)]
    ax[0].bar(labels, rest, bottom=bottom, label="SSH (TCP, key exchange, auth)", color=colors[3])
    ax[0].set(title="Median handshake time (ms), localhost", ylabel="ms")
    ax[0].legend(fontsize=8)
    ax[1].bar(labels, [res[n]["bytes"]["median"] for n in names], color="#5c6b73")
    ax[1].set(title="Bytes on the wire until authenticated", ylabel="bytes")
    for a in ax:
        a.tick_params(axis="x", labelsize=8)
        a.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(path, dpi=130)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--out", default="results")
    a = ap.parse_args()
    logging.basicConfig(level=logging.WARNING)
    res = run_all(a.runs)
    meta = {"runs": a.runs, "machine": platform.processor() or platform.machine(), "platform": platform.platform(),
            "python": platform.python_version()}
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    (out / "handshake_benchmark.json").write_text(json.dumps({"meta": meta, "results": res}, indent=2))
    md = report_markdown(res, meta)
    (out / "handshake_benchmark.md").write_text(md)
    plot(res, out / "handshake_benchmark.png")
    print(md)


if __name__ == "__main__":
    main()
