# Quantum-Safe SSH: Hybrid QKD and Post-Quantum Key Exchange

![tests](https://github.com/anupriya2104/quantum-safe-ssh/actions/workflows/tests.yml/badge.svg)

B.Tech project, IIIT Kottayam: Kanishk Mittal, Satyam Narayan, Anu Priya. Guide: Dr. Mahima Mary Mathews.

SSH sessions start with a classical key exchange (ECDH / X25519 / DH). Shor's algorithm breaks these, so traffic recorded today could be decrypted later ("harvest now, decrypt later").

This project adds a new SSH key exchange, **`qkd-etsi014-sha256`**, whose shared secret is a **QKD key delivered through ETSI GS QKD 014**. When QKD keys are unavailable, the client falls back to the post-quantum hybrid **`mlkem768x25519-sha256`** (ML-KEM-768 + X25519). It **never falls back to classical** key exchange.

**Phase 1** covers the new key exchange, the ETSI GS QKD 014 KMEs, the fallback and the Docker testbed. **Phase 2** adds:
- mutual TLS 1.3 for every KME connection
- ETSI GS QKD 020 multi-domain key relay
- a failure-scenario suite
- a handshake performance analysis

| Condition | Negotiated key exchange | Session |
|---|---|---|
| KME-A reachable, stored keys ≥ θ (θ = 2) | `qkd-etsi014-sha256` | established |
| Stored keys below threshold (θ = 20, pool 10) | `mlkem768x25519-sha256` | established |
| KME-A unreachable | `mlkem768x25519-sha256` | established |
| QKD negotiated but the key cannot be used (e.g. KME-B refuses) | reconnect with `mlkem768x25519-sha256` | established |
| QKD key relayed from another QKD network (ETSI GS QKD 020) | `qkd-etsi014-sha256` | established |
| Relay fails, is tampered with or is not acknowledged in time | key voided, reconnect with `mlkem768x25519-sha256` | established |
| Peer offers only classical key exchange | none | refused |

## Architecture

```
            SSH (key_ID only)
 client ───────────────────────────────▶ ssh-server
 (master SAE)                             (slave SAE)
    │ ETSI 014 over mutual TLS:              │ ETSI 014 over mutual TLS:
    │ status, enc_keys                       │ challenge, dec_keys (+ X.509 challenge-response)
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

## Phase 2

### Mutual TLS 1.3 between SAEs and KMEs (`qssh/tls.py`)

Every SAE→KME and KME→KME request is HTTPS with **TLS 1.3 only**, and **both sides present certificates** from the testbed CA. ETSI GS QKD 014 expects SAE–KME authentication, and GS QKD 020 requires TLS 1.3 with mutual authentication.

Each KME identifies the caller by the certificate's common name:

| Endpoint | Accepted caller |
|---|---|
| KME-A `status` / `enc_keys` | `client-sae` only. This fixes Phase 1's gap where anyone could draw keys. |
| KME-B `challenge` / `dec_keys` | `server-sae` only. The X.509 challenge–response is kept on top. |
| KME-Y `ext_keys` / `void` | `kme-a` only |
| KME-B relay endpoints | `kme-y` only |
| KME-A `ext_keys/ack` | `kme-y` only |

TLS 1.2 clients, clients without a certificate, and certificates from another CA are all refused (tested).

### Multi-domain key delivery with ETSI GS QKD 020 (`qssh/kme/app.py`, `qssh/relay.py`)

```
 client ─(014)─ KME-A ══ trusted node ══ KME-Y ─── QKD link (domain Y) ─── KME-B ─(014)─ ssh-server
 domain X              POST /kmapi/v1/ext_keys  →  202 Accepted
                       ←  POST /kmapi/v1/ext_keys/ack  [{"ack_status": "relayed"}]
```

The client's QKD network (domain X) and the server's (domain Y) meet at a trusted interworking node, where KME-A and KME-Y sit together. GS QKD 020 defines the KME-to-KME API used there.

1. The client asks KME-A for a key as usual (GS QKD 014).
2. KME-A creates a 256-bit key and sends it to KME-Y with `POST /kmapi/v1/ext_keys`. The body is an `ext_key_container`: `keys[{key_id, value}]`, `initiator_sae_id`, `target_sae_ids` and `ack_callback_url`.
3. KME-Y answers **202** straight away (asynchronous mode).
4. KME-Y moves the key across domain Y's QKD link to KME-B. It uses two fresh link keys: one as a **one-time pad** (C = K ⊕ L) and one to authenticate C with a MAC. KME-B checks the MAC, recovers K and stores it under the same `key_id`.
5. KME-Y calls KME-A's `ext_keys/ack` with `ack_status: "relayed"`, or `"failed"`.
6. **KME-A releases the key to the client only after `relayed`.** On `failed` or a timeout, it calls `ext_keys/void` and returns 503, and the client reconnects with ML-KEM.
7. The server fetches the key from KME-B exactly as in Phase 1, so the SSH side does not change at all.

Also implemented:
- `GET /kmapi/versions`
- synchronous mode (no `ack_callback_url`: the result comes back in the 200 response)
- `ext_keys/void`, including the `all_confirmation` rule
- RFC 9457 `application/problem+json` errors

Two parts are this project's own, outside GS QKD 020:
- **The hop from KME-Y to KME-B** (`/relay/v1/*`). The standard leaves movement inside a QKD network to each network.
- **`GET /kmapi/v1/relay_status`.** KME-A uses it to report a meaningful `stored_key_count` in multi-domain mode.

### Failure scenarios (`tests/test_phase2.py`)

| Scenario | Expected and tested behaviour |
|---|---|
| KME-B down after QKD was offered | server cannot get the key → client reconnects with ML-KEM |
| KME-A slow (3 s) | status check times out after 1 s → ML-KEM, total under 2.5 s |
| Redis (key store) outage | KME errors → ML-KEM |
| Keys expired in the pool | not counted in `stored_key_count` → no QKD offer |
| 8 parallel clients, pool of 3 | every session succeeds; at most 3 use QKD, each consuming exactly one key; the rest use ML-KEM |
| KME-Y down (multi-domain) | relay capacity 0 → no QKD offer |
| Relay tampered with (MAC check fails) | relay "failed" → key voided → ML-KEM; nothing usable left at KME-B |
| Ack never arrives | KME-A times out → `ext_keys/void` → key deleted at KME-B → ML-KEM |

### Performance analysis (`qssh/bench.py`)

```bash
python -m qssh.bench --runs 30 --out results
```

This compares five handshakes on one machine using the same SSH server code:
1. classical X25519 (baseline only)
2. ML-KEM-768+X25519
3. QKD with HTTP KMEs
4. QKD with mutual-TLS KMEs
5. QKD across two domains (GS QKD 020)

Each handshake is split into:
- the KME status check
- the client's key fetch
- the server's key fetch
- the SSH part (TCP, key exchange, authentication)

It also counts the bytes on the wire until authentication. It writes `results/handshake_benchmark.{md,json,png}`.

How to read it:
- **Bytes.** QKD sends about the same as classical, because only a 36-byte key_ID goes over SSH. ML-KEM sends roughly twice as much, because its 1,184-byte public key and 1,088-byte ciphertext travel in the handshake.
- **Time.** The extra time for QKD is almost all KME requests. With mutual TLS, each request in this testbed opens a new TLS 1.3 connection: the Flask development server does not keep connections alive. Multi-domain adds the `ext_keys` → relay → ack round trip.
- **Localhost.** The numbers include no network latency. On a real network, each KME request adds one round trip: 2 before the key exchange (status, enc_keys), 2 on the server (challenge, dec_keys) and 1–2 for the relay.

## Repository layout

| Path | What it is |
|---|---|
| `qssh/kex_qkd.py` | The new key exchange plus `register()`. The register hook makes two small changes to paramiko's table: it adds the method and records the negotiated name. |
| `qssh/policy.py` | KME-status-based selection and fallback |
| `qssh/etsi014.py` | ETSI GS QKD 014 client for both SAEs (status, enc_keys, challenge, dec_keys) |
| `qssh/kme/app.py`, `qssh/kme/storage.py` | Mock KMEs (Flask): KME-A, KME-B and the GS QKD 020 interworking KME-Y; the Redis key pools |
| `qssh/relay.py` | One-time-pad and MAC relay across a QKD link (domain Y) |
| `qssh/tls.py` | Mutual TLS 1.3 helpers |
| `qssh/qkd_link.py` | Emulated QKD link that generates matching keys |
| `qssh/ssh_server.py`, `qssh/ssh_client.py` | Quantum-safe SSH server and client (Paramiko 5.1.0) |
| `qssh/pki.py` | Test CA, SAE and KME certificates, SSH host key, `known_hosts` |
| `qssh/testbed.py` | The whole system inside one Python process (used by the tests, demo and benchmark) |
| `qssh/demo.py`, `qssh/bench.py` | No-Docker demo; handshake performance analysis |
| `docker/` | Dockerfile, the Compose testbed, and the multi-domain overlay |
| `tests/` | 34 tests: real SSH handshakes, the KME APIs, mutual TLS, GS QKD 020 and the failure scenarios |

## Run it

### Tests and the no-Docker demo
```bash
pip install -r requirements-dev.txt
python -m pytest -q            # 34 tests
python -m qssh.demo            # QKD session, two fallbacks and a multi-domain session, with live logs
python -m qssh.bench           # performance analysis -> results/
```

### Docker testbed (mutual TLS)
```bash
pip install -r requirements.txt
python -m qssh.pki --out docker/pki           # CA, SAE/KME certificates, host key, known_hosts (once)
cd docker
docker compose up --build                     # terminal 1: redis, qkd-link, kme-a, kme-b, ssh-server + live logs
docker compose run --rm client                # terminal 2: QKD-secured session
docker compose run --rm --no-deps -e QKD_MIN_AVAILABLE_KEYS=20 client   # fallback demo
docker compose stop kme-a && docker compose run --rm --no-deps client   # KME-A unreachable demo
```

### Docker testbed, multi-domain (ETSI GS QKD 020)
```bash
cd docker
docker compose -f docker-compose.yml -f docker-compose.multidomain.yml up --build
docker compose -f docker-compose.yml -f docker-compose.multidomain.yml run --rm client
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
| KMEs refuse clients without a certificate, from another CA, with the wrong identity, or using TLS 1.2 | `test_mtls_*`, `test_tls12_is_refused` |
| Multi-domain relay uses exactly two link keys; the relayed key is used once | `test_multidomain_relay_session_uses_two_link_keys` |
| GS QKD 020 API: validation, sync mode, void, problem+json, caller authentication | `test_gs_qkd_020_api` |

## Limitations (testbed, not production)

- **The quantum channels are emulated.** Redis holds the KMEs' copies of each key, so a "QKD key" is only as secret as Redis. No optical hardware is involved.
- **The trusted node must be trusted.** In multi-domain mode, KME-A and KME-Y see every relayed key. That is inherent to trusted-node relaying, and a known limitation of QKD networks.
- **The relay uses HMAC-SHA256 for authentication.** Real QKD networks use information-theoretic Wegman–Carter MACs. The one-time-pad encryption itself is information-theoretic.
- **In the QKD path, K is only the QKD key.** A compromised KME exposes those sessions. Mixing the QKD key with an ML-KEM secret ("triple hybrid") would remove that single point of failure.
- **Host-key authentication is still classical (Ed25519).** That is safe against "harvest now, decrypt later", but it will need post-quantum signatures once large quantum computers exist.
- **The Flask development server** opens a new TLS connection per request (no keep-alive). That inflates the mutual-TLS times in the benchmark compared with a production KME.
- **GS QKD 020 coverage.** The implemented fields follow the published V1.1.1 (2026-06) API. Unused optional parts (extensions, retry policies, multiple targets per request in the SSH flow) are not implemented.

## Possible next steps
- "Triple hybrid": combine the QKD key with ML-KEM so that neither a KME compromise nor a broken lattice assumption alone breaks a session
- Post-quantum host keys (ML-DSA) for SSH authentication
- Measurements on a real network, or with real QKD hardware behind the same ETSI GS QKD 014 interface

## References
- ETSI GS QKD 014 V1.1.1 (2019): REST-based key delivery API
- ETSI GS QKD 020 V1.1.1 (2026-06): REST-based interoperable key management system API
- RFC 4251, RFC 4253: SSH architecture and transport layer
- P. Kampanakis, D. Stebila, T. Hansen: hybrid ML-KEM key exchange for SSH (`mlkem768x25519-sha256`)
- NIST FIPS 203: ML-KEM
- Paramiko 5.1.0 (the first release with `mlkem768x25519-sha256`)
