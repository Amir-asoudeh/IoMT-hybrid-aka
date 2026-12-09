# Hybrid ECC-Kyber AKA Protocol for IoMT

## Overview
This repository contains the formal security verification (**CryptoVerif 2.13**) and Python performance benchmark for a lightweight hybrid post-quantum Authentication and Key Agreement (AKA) protocol designed for Internet of Medical Things (IoMT) networks.

The proposed scheme combines classical **Elliptic Curve Cryptography (ECC P-256)** with **CRYSTALS-Kyber (ML-KEM-512)** and an **offline Key Distribution Center (KDC)** to establish mutually authenticated, quantum-resistant session keys between a **User ($U_i$)** and a **Healthcare Provider (HP)**.

---

## Repository Contents
* `protocol.cv` — Formal verification model in CryptoVerif 2.13.
* `benchmark.py` — Python implementation for cryptographic primitive benchmarking and end-to-end protocol simulation.
* `requirements.txt` — Python dependencies required to run the benchmark.
* `LICENSE` — MIT License.

---

## Protocol Architecture

### Entities
* **User ($U_i$):** IoMT client / patient device requesting healthcare services.
* **Healthcare Provider (HP):** Medical server authenticating users and establishing session keys.
* **Offline KDC:** Trusted authority involved only during the initial registration phase.

### Cryptographic Primitives
| Primitive | Algorithm / Standard | Security Assumption | Purpose |
| :--- | :--- | :--- | :--- |
| **Post-Quantum KEM** | CRYSTALS-Kyber (ML-KEM-512) | IND-CCA2 | Quantum-resistant key encapsulation |
| **Classical Key Exchange** | ECC (SECP256R1 / P-256) | ECDH | Classical hybrid security layer |
| **Message Authentication** | HMAC-SHA256 | SUF-CMA | Message integrity and authentication (`M2`, `M4`, `M5`) |
| **Key Derivation** | HKDF-SHA256 (RFC 5869) | PRF | Subkey and hybrid session key derivation |
| **Hash & Masking** | SHA-256 & XOR | ROM | Identity privacy (`PID`) and ephemeral key masking |

---

## Formal Security Verification (CryptoVerif 2.13)

All target security properties were formally proved across **23 game transformations**:

| Property | CryptoVerif Query | Type | Status |
| :--- | :--- | :--- | :---: |
| **HP-to-User Authentication** | `inj-event(end_U(a, pk)) ==> inj-event(begin_HP(a, pk))` | Injective Correspondence | **PROVED** |
| **User-to-HP Authentication** | `inj-event(end_HP(a, ct)) ==> inj-event(begin_U(a, ct))` | Injective Correspondence | **PROVED** |
| **User Session Key Secrecy** | `secret SK_U_sec` | Indistinguishability | **PROVED** |
| **HP Session Key Secrecy** | `secret SK_HP_sec` | Indistinguishability | **PROVED** |

### Running the Formal Proof
Make sure [CryptoVerif 2.13](https://bblanche.gitlabpages.inria.fr/CryptoVerif/) is installed and run:
```bash
cryptoverif protocol.cv
