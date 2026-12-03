# Quantum-Safe SSH: Hybrid QKD and Post-Quantum Key Exchange

![tests](https://github.com/OWNER/quantum-safe-ssh/actions/workflows/tests.yml/badge.svg)

B.Tech project, IIIT Kottayam: Kanishk Mittal, Satyam Narayan, Anu Priya. Guide: Dr. Mahima Mary Mathews.

SSH sessions start with a classical key exchange (ECDH / X25519 / DH). Shor's algorithm breaks these, so traffic recorded today could be decrypted later ("harvest now, decrypt later").

This project adds a new SSH key exchange, **`qkd-etsi014-sha256`**, whose shared secret is a **QKD key delivered through ETSI GS QKD 014**. When QKD keys are unavailable, the client falls back to the post-quantum hybrid **`mlkem768x25519-sha256`** (ML-KEM-768 + X25519). It **never falls back to classical** key exchange.

| Condition | Negotiated key exchange | Session |
|---|---|---|
| KME-A reachable, stored keys ≥ θ (θ = 2) | `qkd-etsi014-sha256` | established |
| Stored keys below threshold (θ = 20, pool 10) | `mlkem768x25519-sha256` | established |
| KME-A unreachable | `mlkem768x25519-sha256` | established |
| QKD negotiated but the key cannot be used (e.g. KME-B refuses) | reconnect with `mlkem768x25519-sha256` | established |
| Peer offers only classical key exchange | none | refused |

## Architecture

```
            SSH (key_ID only)                       
 client ───────────────────────────────▶ ssh-server
 (master SAE)                             (slave SAE)
    │ ETSI 014: status, enc_keys              │ ETSI 014: challenge, dec_keys (X.509 + RSA-PSS)
    ▼                                         ▼
  KME-A ◀──── emulated quantum channel ────▶ KME-B
            (Redis: the same key stored for both KMEs,
             filled by qkd-link: 1 key / 5 s, pool 10)
```

- **SSH client = master SAE, SSH server = slave SAE.** Each talks only to its own KME.
- The **256-bit key stays in the KMEs**. Only its `key_ID` travels inside SSH.
- **KME-B releases a key only to the registered slave SAE.** The server must present a certificate issued by the testbed CA (CN = its SAE ID) and an RSA-PSS signature over a fresh, single-use challenge bound to the requested key_ID. The key is then deleted (Redis `GETDEL`), so it can be used only once.

### The `qkd-etsi014-sha256` key exchange (`qssh/kex_qkd.py`)

```
client                                         server
KME-A enc_keys → (key_ID, K)
SSH_MSG_KEX_QKD_INIT (30)  string key_ID   ──▶
                                               KME-B challenge + dec_keys(key_ID) → K
                                               H = SHA-256(V_C‖V_S‖I_C‖I_S‖K_S‖key_ID‖K)
                     ◀──  SSH_MSG_KEX_QKD_REPLY (31)  string K_S, string sig_hostkey(H)
verify host-key signature over H
```

- **K is the QKD key**, encoded as an SSH string (the same way the ML-KEM hybrid encodes K). The session keys are derived from K and H as in RFC 4253 §7.2.
- **Downgrade protection.** Both KEXINIT messages (I_C, I_S) are inside H, and H is signed by the host key. Stripping `qkd-etsi014-sha256` from the offer therefore breaks the signature.
- **Rekeying** runs the exchange again and takes a fresh QKD key (tested).

### Crypto-agile selection (`qssh/policy.py`)

Before KEXINIT, the client asks KME-A for `status` (1 s timeout):
- **If KME-A holds at least θ keys**, the client offers `qkd-etsi014-sha256, mlkem768x25519-sha256`.
- **Otherwise** it offers only `mlkem768x25519-sha256`.
- **Classical methods are never offered**, and the server accepts only these two.

## Repository layout

| Path | What it is |
|---|---|
| `qssh/kex_qkd.py` | The new key exchange plus `register()`. The register hook makes two small changes to paramiko's table: it adds the method and records the negotiated name. |
| `qssh/policy.py` | KME-status-based selection and fallback |
| `qssh/etsi014.py` | ETSI GS QKD 014 client for both SAEs (status, enc_keys, challenge, dec_keys) |
| `qssh/kme/app.py`, `qssh/kme/storage.py` | Mock KMEs (Flask) and the Redis key pools |
| `qssh/qkd_link.py` | Emulated QKD link that generates matching keys |
| `qssh/ssh_server.py`, `qssh/ssh_client.py` | Quantum-safe SSH server and client (Paramiko 5.1.0) |
| `qssh/pki.py` | Test CA, SAE certificates, SSH host key, `known_hosts` |
| `docker/` | Dockerfile and the Compose testbed |
| `tests/` | 19 tests: real SSH handshakes against in-process KMEs, plus the KME API and its authentication |

## Run it

### Tests (no Docker needed)
```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

### Docker testbed
```bash
pip install -r requirements.txt
python -m qssh.pki --out docker/pki           # CA, certificates, host key, known_hosts (once)
cd docker
docker compose up --build                     # terminal 1: redis, qkd-link, kme-a, kme-b, ssh-server + live logs
docker compose run --rm client                # terminal 2: QKD-secured session
docker compose run --rm --no-deps -e QKD_MIN_AVAILABLE_KEYS=20 client   # fallback demo
docker compose stop kme-a && docker compose run --rm --no-deps client   # KME-A unreachable demo
```

Example client output:
```
[client] KME-A stored_key_count: 10 >= theta 2 -> offer qkd-etsi014-sha256
[client] Sending SSH_MSG_KEX_QKD_INIT (key_ID=e1b565df-...)
[client] Key Exchange Negotiated: qkd-etsi014-sha256
[client] QKD SSH Session Verification OK (both sides report qkd-etsi014-sha256)
```

## Security properties and the tests that check them

| Property | Test |
|---|---|
| Only the key_ID crosses the SSH connection. A TCP relay records the whole session: the key_ID appears and the 256-bit key does not. | `test_only_key_id_crosses_the_network` |
| Each key is used once: KME-B deletes it, and a replay is rejected | `test_both_sides_get_the_same_key_once` |
| KME-B rejects certificates from another CA, a certificate for another SAE, and expired certificates | `test_kme_b_rejects_bad_certificates` |
| KME-B rejects unknown, reused or wrongly signed challenges | `test_kme_b_rejects_bad_or_reused_challenge` |
| Fallback when the pool is below θ, KME-A is unreachable, the pool empties, or KME-B refuses | `test_fallback_*`, `test_*_retries_with_mlkem` |
| No downgrade to classical, from either side | `test_never_downgrades_to_classical`, `test_server_refuses_classical_only_client` |
| Host-key pinning and password authentication | `test_host_key_pinning`, `test_wrong_password_rejected` |
| Rekeying consumes a fresh QKD key | `test_rekey_takes_a_fresh_qkd_key` |

## Limitations (testbed, not production)

- **The quantum channel is emulated.** Redis holds both KMEs' copies of each key, so the "QKD key" is only as secret as Redis. No optical hardware is involved.
- **KME-A does not authenticate the client.** Anyone on `qkd-net` can request keys from it. ETSI GS QKD 014 expects mutual TLS between SAE and KME for both sides (planned).
- **Plain HTTP inside the testbed network.** The key travels from KME to SAE unencrypted on the Docker network (fixed by the planned HTTPS / mutual TLS).
- **In the QKD path, K is only the QKD key.** If a KME were compromised, those sessions would be exposed. Combining the QKD key with an ML-KEM secret ("triple hybrid") would remove that single point of failure.
- **Host-key authentication is still classical (Ed25519).** That is safe against "harvest now, decrypt later", since authentication cannot be attacked after the fact, but it will need post-quantum signatures once large quantum computers exist.
- **A race between the status check and `enc_keys`.** θ ≥ 2 keeps a margin. If the pool still runs out, the client reconnects with ML-KEM.

## Planned work
- Multi-domain key delivery (ETSI GS QKD 020)
- HTTPS / mutual TLS between SAEs and KMEs
- More failure scenarios
- Performance analysis of QKD vs ML-KEM handshakes

## References
- ETSI GS QKD 014 V1.1.1 (2019): REST-based key delivery API
- RFC 4251, RFC 4253: SSH architecture and transport layer
- P. Kampanakis, D. Stebila, T. Hansen: hybrid ML-KEM key exchange for SSH (`mlkem768x25519-sha256`)
- NIST FIPS 203: ML-KEM
- Paramiko 5.1.0 (the first release with `mlkem768x25519-sha256`)
