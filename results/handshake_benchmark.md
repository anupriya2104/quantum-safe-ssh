# Handshake benchmark (100 runs per scenario, localhost)

Machine: Intel64 Family 6 Model 140 Stepping 2, GenuineIntel | Python 3.12.3

Median (p90) in milliseconds; bytes = on the wire until the session is authenticated.

| scenario | total | KME status check | TCP + key exchange + auth | client KME (enc_keys) | server KME (challenge + dec_keys) | bytes |
|---|---|---|---|---|---|---|
| classical X25519 (baseline) | 11.4 (23.8) | 0.0 (0.0) | 11.4 (23.8) | 0.0 (0.0) | 0.0 (0.0) | 2400 |
| ML-KEM-768+X25519 | 24.2 (41.8) | 8.4 (20.6) | 14.4 (23.1) | 0.0 (0.0) | 0.0 (0.0) | 4672 |
| QKD, HTTP KMEs | 59.7 (85.5) | 9.0 (19.3) | 49.8 (69.7) | 9.3 (18.4) | 22.8 (31.9) | 2384 |
| QKD, mutual-TLS KMEs | 94.5 (149.9) | 25.4 (35.8) | 69.0 (114.8) | 20.0 (38.8) | 38.1 (70.4) | 2384 |
| QKD, multi-domain (GS QKD 020) | 175.4 (253.6) | 45.8 (68.2) | 130.8 (184.9) | 86.1 (117.8) | 33.0 (62.1) | 2384 |
