# Hybrid ECC–ML-KEM IoMT Authentication Protocol Verification & Benchmark

## Overview
This repository contains the formal security verification and two-platform performance evaluation accompanying the paper:
**"A Provably Secure and Efficient Hybrid ECC–ML-KEM Authentication and Key Agreement Scheme for IoMT."**

The proposed protocol combines classical **Elliptic Curve Cryptography (NIST P-256 / SECP256R1)** with **NIST FIPS 203 ML-KEM-512 (CRYSTALS-Kyber)** and an **offline Key Distribution Center (KDC)** to establish mutually authenticated, quantum-resistant session keys between a resource-constrained Patient/User terminal ($U_i$) and a Healthcare Provider server ($HP$). All heavy lattice operations (`KeyGen` and `Decaps`) are offloaded to $HP$, leaving $U_i$ with only a single `ML-KEM-512.Encaps` call and three P-256 scalar multiplications.

---

## 🔒 Security Features
- **Hybrid Post-Quantum Security:** Combines IND-CCA2 ML-KEM-512 with ephemeral NIST P-256 ECDH for defense-in-depth against both classical and quantum adversaries.
- **Asymmetric User-Side Offloading:** Shifts `ML-KEM.KeyGen` and `ML-KEM.Decaps` to the server ($HP$), reducing user-side latency by up to **66.0%**.
- **Offline KDC Architecture:** After one-time enrollment, the KDC stays completely offline; $HP$ authenticates registered users locally via the shared verification token $h(ST)$.
- **Mutual Authentication:** Bidirectional verification between $U_i$ and $HP$ proven via injective correspondence in CryptoVerif 2.13.
- **Perfect Forward Secrecy (PFS):** Per-session ephemeral ECC scalars ($r_1, r_2$) and ephemeral ML-KEM keys ($pk_{ml}, sk_{ml}$) protect past sessions even under subsequent long-term key compromise.
- **Message Integrity & DoS Resistance:** SUF-CMA HMAC-SHA256 tags (`M2`, `M4`, `M5`) with timestamps (`T1`, `T2`, `T3`) prevent tampering, replay, and unauthenticated `ML-KEM.KeyGen` exhaustion.
- **User Anonymity:** Dynamic masking (`M1`) conceals the user's real identity ($ID_i$) and pseudonym ($PID_i$) over the open wireless channel.

---

## 📋 Formal Verification Results (CryptoVerif 2.13)
The computational-model specification formally proves **4 security queries** across **23 automated game transformations** (Games 1–23), relying solely on post-quantum sound assumptions (`PRF_1` and `SUF_CMA_det_mac`) without invoking the classical Random Oracle Model:

| Property | CryptoVerif Query | Type | Status | Description |
| :--- | :--- | :--- | :---: | :--- |
| **P1: HP-to-User Authentication** | `inj-event(end_U(a, pk)) ==> inj-event(begin_HP(a, pk))` | Injective Correspondence | **PROVED** | Authenticates $HP$ and binds `pk_ml` inside `M4` against MITM/replay |
| **P2: User-to-HP Authentication** | `inj-event(end_HP(a, ct)) ==> inj-event(begin_U(a, ct))` | Injective Correspondence | **PROVED** | Authenticates $U_i$ and binds `c_ml` inside `M5` against replay/forgery |
| **P3: User Session Key Secrecy** | `secret SK_U_sec` | Secrecy | **PROVED** | Indistinguishability of $U_i$'s derived session key ($SK_{uh}$) |
| **P4: HP Session Key Secrecy** | `secret SK_HP_sec` | Secrecy | **PROVED** | Indistinguishability of $HP$'s derived session key ($SK_{hu}$) |

---

## 🔗 Protocol Architecture

### Entities
- **Patient / User Terminal ($U_i$):** Resource-constrained mobile/IoMT device executing local login verification, P-256 ECDH, and a single `ML-KEM-512.Encaps`.
- **Healthcare Provider ($HP$):** Clinical server authenticating users locally via $h(ST)$ and executing offloaded `ML-KEM-512.KeyGen` and `Decaps`.
- **Offline KDC:** Trusted center active only during one-time system setup and registration.

### Cryptographic Primitives
| Primitive | Algorithm / Standard | Security Assumption | Purpose |
| :--- | :--- | :--- | :--- |
| **Post-Quantum KEM** | ML-KEM-512 (NIST FIPS 203) | IND-CCA2 (MLWE) | Ephemeral quantum-resistant key encapsulation |
| **Classical Key Exchange** | ECC (NIST P-256 / SECP256R1) | ECDHP / ECDLP | Classical hybrid key agreement |
| **MAC** | HMAC-SHA256 | SUF-CMA | Message integrity and mutual authentication (`M2`, `M4`, `M5`) |
| **Key Derivation** | HKDF-SHA256 (RFC 5869) | PRF / Extractor | Domain-separated subkeys (`mk2`, `mk4`, `mk5`, `kk`) and hybrid `SK` |
| **Hash & Masking** | SHA-256 & XOR | Collision Resistance | Pseudonym (`PID_i`) and ephemeral point (`R_hp`) masking |

---

## 🧪 Reproducibility & Performance Evaluation

### 1. Reproducing the CryptoVerif Proof
Requires **CryptoVerif 2.13**:
```bash
cryptoverif protocol.cv
```
*(Expected output: `4/4` queries `PROVED` across 23 game transformations.)*

### 2. Two-Platform Benchmark Results (Python)
Evaluated under standardized **NIST FIPS 203 (ML-KEM-512)** parameters using `cryptography` (OpenSSL-backed NIST P-256, SHA-256, HMAC, HKDF, AES-GCM) and `kyber-py` (ML-KEM-512):
- **User ($U_i$) Testbed:** Samsung Galaxy A52 (ARM64 octa-core Kryo-4XX @ 2.32 GHz, 8 GB RAM, Android 14, Python 3.14.10 in Termux)
- **Server ($HP$) Testbed:** Intel Core i5-9400 @ 2.90 GHz, 16 GB RAM, Windows 10, Python 3.13.5

#### Primitive Execution Times (Table IV)
| Primitive | User (ms) | Server (ms) |
| :--- | :---: | :---: |
| SHA-256 ($T_h$) | `0.0014` | `0.0009` |
| HMAC-SHA256 ($T_{hmac}$) | `0.0054` | `0.0036` |
| HKDF-SHA256 ($T_{hkdf}$) | `0.0123` | `0.0176` |
| ECC P-256 Scalar Mult ($T_{ecc}$) | `0.1582` | `0.0588` |
| AES-256-GCM ($T_{se}$) | `0.0016` | `0.0038` |
| ML-KEM-512 KeyGen ($T_{kk}$) | `5.0572` | `2.5414` |
| ML-KEM-512 Encaps ($T_{ke}$) | `7.4958` | `3.6166` |
| ML-KEM-512 Decaps ($T_{kd}$) | `10.7973` | `5.1113` |

#### End-to-End Protocol Summary (Tables V & VI)
| Metric | Proposed Protocol (Ours) |
| :--- | :---: |
| **User ($U_i$) Analytical Time** | **`8.0059 ms`** *(up to 66.0% reduction)* |
| **User ($U_i$) 50-Run Simulation Avg (Galaxy A52)** | **`8.7230 ms`** |
| **Server ($HP$) Analytical Time** | **`7.8611 ms`** |
| **Total Analytical Computation Time** | **`15.8670 ms`** *(18.5%–50.8% reduction)* |
| **Communication Overhead (3 Passes)** | **`1,816 bytes`** (`14,528 bits`: Msg1 `136 B`, Msg2 `872 B`, Msg3 `808 B`) |
| **Persistent Storage Overhead** | **`160 bytes`** ($U_i$) / **`96 bytes`** ($HP$) |

#### Running the Benchmark
**Desktop (Windows / Linux / macOS):**
```bash
pip install cryptography kyber-py
python benchmark.py
```

**Android Smartphone (Termux):**
```bash
pkg install python python-cryptography -y
pip install kyber-py
python benchmark.py
```

---

## 📝 Modeling Notes & Scope
- **Subkey Modeling:** In the mechanized CryptoVerif model (`Theorem 1`), the four domain-separated subkeys (`mk2`, `mk4`, `mk5`, `kk`) derived from $B_i$ via `HKDF-Expand` are modeled as independent keys under uncompromised credential sessions. Post-session long-term key compromise (PFS) and two-regime hybrid fallback (ECC-broken vs. ML-KEM-broken) are analyzed in `Theorem 2` of the paper.
- **Benchmark Scope:** Python timing results measure pure cryptographic computation and exclude wireless propagation delay. Raw smartphone benchmark logs are included for reproducibility.

---

## 📚 References
1. **CryptoVerif:** B. Blanchet and C. Jacomme, *"Post-quantum sound CryptoVerif and verification of hybrid TLS and SSH key-exchanges,"* IEEE CSF 2024. https://bblanche.gitlabpages.inria.fr/CryptoVerif/
2. **ML-KEM (CRYSTALS-Kyber):** NIST FIPS 203, *"Module-Lattice-Based Key-Encapsulation Mechanism Standard,"* Aug. 2024.
3. **HKDF:** H. Krawczyk and P. Eronen, *"HMAC-based Extract-and-Expand Key Derivation Function (HKDF),"* IETF RFC 5869, May 2010.

---

## 📄 License
This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
