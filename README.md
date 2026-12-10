**# Hybrid ECC-Kyber IoMT Authentication Protocol Verification

## Overview
This repository contains the formal security verification and performance evaluation of a lightweight hybrid post-quantum Authentication and Key Agreement (AKA) protocol for **Internet of Medical Things (IoMT)** environments using **CryptoVerif 2.13** and **Python**. The proposed protocol integrates classical **Elliptic Curve Cryptography (ECC P-256)** with **CRYSTALS-Kyber (ML-KEM-512)** and a **Key Distribution Center (KDC)** to provide mutually authenticated, quantum-resistant session key agreement between a User ($U_i$) and a Healthcare Provider (HP).

---

## 🔒 Security Features
* **Hybrid Post-Quantum Security:** Combines IND-CCA2 ML-KEM-512 with classical ECC (SECP256R1) for transition-safe quantum resistance.
* **Mutual Authentication:** Bidirectional verification between User ($U_i$) and Healthcare Provider (HP) via injective correspondence.
* **Forward Secrecy:** Ephemeral ECC and ML-KEM keys ensure session key independence even if long-term secrets are compromised.
* **Message Integrity:** SUF-CMA HMAC-SHA256 authentication tags (`M2`, `M4`, `M5`) protect against tampering.
* **Identity Privacy:** Dynamic masking (`M1`) conceals the user's identity (`PID_i`) over the public channel.

---

## 📋 Verified Security Properties
The CryptoVerif 2.13 model formally proves **4 core security properties** across **23 game transformations**:

| Property | CryptoVerif Query | Type | Status | Description |
| :--- | :--- | :--- | :---: | :--- |
| **P1: HP-to-User Authentication** | `inj-event(end_U(a, pk)) ==> inj-event(begin_HP(a, pk))` | Injective Correspondence | **PROVED** | Authenticates HP and prevents replay of `M4` / `pk_ml` |
| **P2: User-to-HP Authentication** | `inj-event(end_HP(a, ct)) ==> inj-event(begin_U(a, ct))` | Injective Correspondence | **PROVED** | Authenticates User and prevents replay of `M5` / `c_ml` |
| **P3: User Session Key Secrecy** | `secret SK_U_sec` | Secrecy | **PROVED** | Indistinguishability of User's derived session key |
| **P4: HP Session Key Secrecy** | `secret SK_HP_sec` | Secrecy | **PROVED** | Indistinguishability of HP's derived session key |

---

## 🔗 Protocol Architecture

### Entities
* **User ($U_i$):** Medical service requester.
* **Healthcare Provider (HP):** Medical server responsible for authentication and session establishment.
* **KDC:** Trusted Key Distribution Center involved during the initial registration phase.

### Cryptographic Primitives
| Primitive | Algorithm / Standard | Security Assumption | Purpose |
| :--- | :--- | :--- | :--- |
| **Post-Quantum KEM** | CRYSTALS-Kyber (ML-KEM-512) | IND-CCA2 | Quantum-resistant key encapsulation |
| **Classical Key Exchange** | ECC (SECP256R1 / P-256) | ECDH / DH | Classical hybrid key agreement |
| **MAC** | HMAC-SHA256 | SUF-CMA | Message integrity and authentication (`M2`, `M4`, `M5`) |
| **Key Derivation** | HKDF-SHA256 (RFC 5869) | PRF | Subkey separation and hybrid session key derivation |
| **Hash & Masking** | SHA-256 & XOR | Random Oracle Model (ROM) | Hidden identity (`PID_i`) and ephemeral key masking |

---

## 🛡️ Security Analysis

### Cryptographic Assumptions
* **ML-KEM-512 (IND-CCA2):** Indistinguishability under adaptive chosen-ciphertext attacks against quantum adversaries.
* **ECC P-256 (ECDH):** Computational hardness of the Elliptic Curve Diffie-Hellman problem.
* **HMAC-SHA256 (SUF-CMA):** Strong unforgeability under chosen-message attacks.
* **HKDF-SHA256 (PRF):** Pseudorandom function security for domain-separated key derivation.
* **SHA-256 (ROM):** Idealized hash function used for identity and ephemeral value masking.

### Attack Resistance
* ✅ **Replay Attacks:** Prevented by injective correspondence properties, fresh nonces, and timestamps (`T1`, `T2`, `T3`).
* ✅ **Man-in-the-Middle (MITM):** Mitigated by binding ephemeral ECC/KEM values inside authenticated MAC tags (`M2`, `M4`, `M5`).
* ✅ **Quantum Attacks:** Hybrid integration of ML-KEM-512 protects session keys against harvest-now, decrypt-later threats.
* ✅ **Forward Secrecy:** Ephemeral keys (`r1`, `r2`, `s_ml`) guarantee past session keys remain secure.
* ✅ **Data Tampering:** HMAC-SHA256 verification detects unauthorized modifications in transit.
* ✅ **Identity Disclosure:** Masked transmission (`M1`) prevents eavesdroppers from linking sessions to `PID_i`.

---

## 🧪 Testing & Validation

### Formal Verification Results
* **Tool:** CryptoVerif 2.13
* **Total Queries:** 4
* **Success Rate:** 100% (`4/4 proved`)
* **Game Transformations:** 23 total games

To reproduce the formal proof:
```bash
cryptoverif protocol.cv
```

### Performance Benchmark Results (Python)
Evaluated on **Windows 10 (Intel64 CPU, Python 3.13.5)** using `cryptography` and `kyber-py`:

| Metric | Value (ms) |
| :--- | :---: |
| SHA-256 ($T_h$) | `0.0009` |
| HMAC-SHA256 ($T_{hmac}$) | `0.0036` |
| HKDF-SHA256 ($T_{hkdf}$) | `0.0176` |
| ECC P-256 ECDH ($T_{ecc}$) | `0.0588` |
| ML-KEM-512 KeyGen ($T_{kk}$) | `2.5414` |
| ML-KEM-512 Encaps ($T_{ke}$) | `3.6166` |
| ML-KEM-512 Decaps ($T_{kd}$) | `5.1113` |
| **User ($U_i$) Total Time (50-run avg)** | **`4.2608`** |
| **HP Total Time (50-run avg)** | **`8.5725`** |
| **Total End-to-End Protocol Time** | **`12.8332`** |

To run the benchmark:
```bash
pip install cryptography kyber-py
python benchmark.py
```

### Modeling Notes & Known Limitations
* **ROM Dependency:** Identity masking (`M1`) and ephemeral key masking (`M3`) rely on the Random Oracle Model assumption.
* **Benchmark Scope:** Python timing measurements reflect pure computational overhead and exclude network propagation latency.

---

## 📚 References
1. **CryptoVerif:** B. Blanchet, *CryptoVerif: Computationally Sound Mechanized Prover for Cryptographic Protocols*, https://bblanche.gitlabpages.inria.fr/CryptoVerif/
2. **ML-KEM (CRYSTALS-Kyber):** NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*, 2024.
3. **HKDF:** H. Krawczyk and P. Eronen, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, IETF RFC 5869.

---

## 📄 License
This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
**
