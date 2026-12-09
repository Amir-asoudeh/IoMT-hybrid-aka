# Hybrid ECC-Kyber IoMT Authentication Protocol Verification

## Overview
This repository contains the formal security verification and performance evaluation of a lightweight hybrid post-quantum Authentication and Key Agreement (AKA) protocol for **Internet of Medical Things (IoMT)** environments using **CryptoVerif 2.13** and **Python**. The proposed protocol integrates classical **Elliptic Curve Cryptography (ECC P-256)** with **CRYSTALS-Kyber (ML-KEM-512)** and an **offline Key Distribution Center (KDC)** to provide mutually authenticated, quantum-resistant session key agreement between a User ($U_i$) and a Healthcare Provider (HP).

---

## 🔒 Security Features
* **Hybrid Post-Quantum Security:** Combines IND-CCA2 ML-KEM-512 with classical ECC (SECP256R1) for transition-safe quantum resistance.
* **Mutual Authentication:** Bidirectional verification between User ($U_i$) and Healthcare Provider (HP) via injective correspondence.
* **Forward Secrecy:** Ephemeral ECC and ML-KEM keys ensure session key independence even if long-term secrets are compromised.
* **Message Integrity:** SUF-CMA HMAC-SHA256 authentication tags (`M2`, `M4`, `M5`) protect against tampering.
* **Identity Privacy:** Dynamic masking (`M1`) conceals the user's identity (`PID_i`) over the public channel.
* **Offline KDC Architecture:** Eliminates the KDC as an online bottleneck during the authentication phase.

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
* **User ($U_i$):** Medical service requester / IoMT client device.
* **Healthcare Provider (HP):** Medical server responsible for authentication and session establishment.
* **Offline KDC:** Trusted authority involved only during the initial registration phase.

### Cryptographic Primitives
| Primitive | Algorithm / Standard | Security Assumption | Purpose |
| :--- | :--- | :--- | :--- |
| **Post-Quantum KEM** | CRYSTALS-Kyber (ML-KEM-512) | IND-CCA2 | Quantum-resistant key encapsulation |
| **Classical Key Exchange** | ECC (SECP256R1 / P-256) | ECDH / DH | Classical hybrid key agreement |
| **MAC** | HMAC-SHA256 | SUF-CMA | Message integrity and authentication (`M2`, `M4`, `M5`) |
| **Key Derivation** | HKDF-SHA256 (RFC 5869) | PRF | Subkey separation and hybrid session key
