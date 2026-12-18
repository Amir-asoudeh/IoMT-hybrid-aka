# Hybrid ECC-ML-KEM IoMT Authentication Protocol

Formal verification model and Python benchmark suite accompanying the paper:
**"A Provably Secure and Efficient Hybrid ECC–ML-KEM Authentication and Key Agreement Scheme for IoMT."**

The protocol pairs NIST P-256 ECDH with NIST FIPS 203 ML-KEM-512 and an offline Key Distribution Center (KDC) for mutual authentication between a patient device ($U_i$) and a healthcare provider server ($HP$). After one-time enrollment, `ML-KEM-512.KeyGen` and `ML-KEM-512.Decaps` run on $HP$, so $U_i$ performs only one `ML-KEM-512.Encaps` and three P-256 scalar multiplications per handshake.

## Repository Contents

- `Hybrid.cv`: CryptoVerif 2.13 specification of the three-pass handshake.
- `benchmark.py`: Primitive benchmarks, analytical comparison, and 50-run end-to-end handshake simulation in Python (runs on desktop and Android/Termux).

## Formal Verification (CryptoVerif 2.13)

`Hybrid.cv` verifies four security queries across 23 game transformations under post-quantum sound `PRF_1` and `SUF_CMA_det_mac` assumptions:

| Property | CryptoVerif Query | Status |
| :--- | :--- | :---: |
| Server-to-user authentication | `inj-event(end_U(a, pk)) ==> inj-event(begin_HP(a, pk))` | PROVED |
| User-to-server authentication | `inj-event(end_HP(a, ct)) ==> inj-event(begin_U(a, ct))` | PROVED |
| User session-key secrecy | `secret SK_U_sec` | PROVED |
| Server session-key secrecy | `secret SK_HP_sec` | PROVED |

In `Hybrid.cv` (Theorem 1), the four domain-separated subkeys (`mk2`, `mk4`, `mk5`, `kk`) derived via `HKDF-Expand` are modeled as independent uncompromised keys. Post-session compromise of long-term keys (hybrid forward secrecy under ECC-broken or ML-KEM-broken regimes) is analyzed in Theorem 2 of the paper.

To reproduce the proof with CryptoVerif 2.13:

```bash
cryptoverif Hybrid.cv
```

## Performance Benchmarks

Experiments use Python with `cryptography` (OpenSSL-backed P-256, SHA-256, HMAC-SHA256, HKDF-SHA256, AES-256-GCM) and `kyber-py` (ML-KEM-512):

- **User device ($U_i$):** Samsung Galaxy A52 (ARM64 octa-core Kryo-4XX @ 2.32 GHz, 8 GB RAM, Android 14, Python 3.14.10 in Termux)
- **Server ($HP$):** Intel Core i5-9400 @ 2.90 GHz, 16 GB RAM, Windows 10, Python 3.13.5

### Measured Primitive Timings (Table IV)

| Primitive | User (ms) | Server (ms) |
| :--- | :---: | :---: |
| SHA-256 ($T_h$) | 0.0014 | 0.0009 |
| HMAC-SHA256 ($T_{hmac}$) | 0.0054 | 0.0036 |
| HKDF-SHA256 ($T_{hkdf}$) | 0.0123 | 0.0176 |
| ECC P-256 scalar mult ($T_{ecc}$) | 0.1582 | 0.0588 |
| AES-256-GCM ($T_{se}$) | 0.0016 | 0.0038 |
| Fuzzy extractor reproduction ($T_{fe}$) | 0.1582 | 0.0588 |
| ML-KEM-512 KeyGen ($T_{kk}$) | 5.0572 | 2.5414 |
| ML-KEM-512 Encaps ($T_{ke}$) | 7.4958 | 3.6166 |
| ML-KEM-512 Decaps ($T_{kd}$) | 10.7973 | 5.1113 |

### Protocol Summary (Tables V and VI)

| Metric | Value |
| :--- | :--- |
| User ($U_i$) analytical time | 8.0196 ms (up to 65.9% lower than compared schemes) |
| User ($U_i$) 50-run end-to-end avg (Galaxy A52) | 8.7230 ms |
| Server ($HP$) analytical time | 7.8778 ms |
| Total analytical computation time | 15.8974 ms (18.4%–50.7% lower than compared schemes) |
| Communication overhead (3 passes) | 1816 bytes / 14528 bits (Msg1: 136 B, Msg2: 872 B, Msg3: 808 B) |
| Communication savings vs. baselines [35]–[38] | 25.3%–27.2% (baselines: 2432–2496 bytes) |
| Persistent storage | 160 bytes ($U_i$) / 96 bytes ($HP$) |

Timings measure cryptographic computation only and exclude wireless propagation delay. Because $A_i$ is transmitted in `Msg1` so $HP$ can recompute $B_i'$ without a per-user lookup table, the protocol provides user identity privacy rather than full session unlinkability.

### Running the Benchmark

Desktop (Windows / Linux / macOS):

```bash
pip install cryptography kyber-py
python benchmark.py
```

Android (Termux):

```bash
pkg install python python-cryptography -y
pip install kyber-py
python benchmark.py
```

## License

MIT License (see [LICENSE](LICENSE)).
