#!/usr/bin/env python3
# Benchmark and protocol simulation for the Hybrid ECC (P-256) + ML-KEM-512 AKA scheme.
# Dependencies: cryptography, kyber-py

import argparse
import hashlib
import hmac
import os
import platform
import struct
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

try:
    from kyber_py.ml_kem import ML_KEM_512

    KEM_NAME = "ML-KEM-512 (kyber-py)"

    def mlkem_keygen():
        return ML_KEM_512.keygen()

    def mlkem_encaps(pk):
        ss, ct = ML_KEM_512.encaps(pk)
        return ct, ss

    def mlkem_decaps(ct, sk):
        return ML_KEM_512.decaps(sk, ct)

except ImportError:
    from kyber import Kyber512

    KEM_NAME = "Kyber512 (kyber-py)"

    def mlkem_keygen():
        return Kyber512.keygen()

    def mlkem_encaps(pk):
        return Kyber512.enc(pk)

    def mlkem_decaps(ct, sk):
        return Kyber512.dec(ct, sk)


DELTA_T_MS = 5000


def h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def h1(data: bytes) -> bytes:
    return hashlib.sha256(b"h1|" + data).digest()


def h3(data: bytes) -> bytes:
    return hashlib.sha256(b"h3|" + data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError(f"XOR length mismatch: {len(a)} vs {len(b)}")
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")


def derive_subkeys(b_i: bytes):
    okm = HKDFExpand(
        algorithm=hashes.SHA256(),
        length=128,
        info=b"ContextSubKeys",
    ).derive(b_i)
    return okm[0:32], okm[32:64], okm[64:96], okm[96:128]


def derive_session_key(kk: bytes, ikm: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=kk,
        info=b"HybridSessionKey",
    ).derive(ikm)


def point_to_bytes(pub_key: ec.EllipticCurvePublicKey) -> bytes:
    comp = pub_key.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.CompressedPoint,
    )
    return comp[1:]


def point_from_bytes(x_bytes: bytes) -> ec.EllipticCurvePublicKey:
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), b"\x02" + x_bytes)


def ts_now() -> bytes:
    return struct.pack(">Q", int(time.time() * 1000))


def ts_fresh(ts_bytes: bytes, delta_ms: int = DELTA_T_MS) -> bool:
    t_val = struct.unpack(">Q", ts_bytes)[0]
    return abs(int(time.time() * 1000) - t_val) <= delta_ms


def measure(func, iters: int = 200) -> float:
    for _ in range(min(5, iters)):
        func()
    t0 = time.perf_counter()
    for _ in range(iters):
        func()
    return ((time.perf_counter() - t0) / iters) * 1000.0


# Phase 1 & 2: System setup and offline registration
def setup_and_register():
    s_kdc = os.urandom(32)
    h_st = h(os.urandom(32))

    # HP registration
    id_hp = b"HP_Hospital_01"
    x_hp = ec.generate_private_key(ec.SECP256R1())
    p_hp = x_hp.public_key()
    p_hp_bytes = point_to_bytes(p_hp)
    hid_hp = h(id_hp + s_kdc)

    hp_state = {
        "ID_hp": id_hp,
        "HID_hp": hid_hp,
        "h_ST": h_st,
        "x_hp": x_hp,
        "P_hp": p_hp,
        "P_hp_bytes": p_hp_bytes,
    }

    # User (U_i) registration
    id_i = b"Patient_001"
    pw_i = b"MedicalPass#2026"
    nonce_a = os.urandom(32)

    pid_i = h(id_i + nonce_a)
    hpw_i = h(pw_i + id_i + nonce_a)

    nonce_z = os.urandom(32)
    a_i = h(pid_i + nonce_z)
    b_i = h(a_i + h_st)
    c_i = xor_bytes(b_i, hpw_i)

    m_a = xor_bytes(nonce_a, h(id_i + pw_i))
    v_i = h(a_i + pid_i + hpw_i)

    user_device = {
        "C_i": c_i,
        "A_i": a_i,
        "V_i": v_i,
        "M_a": m_a,
        "P_hp": p_hp,
        "P_hp_bytes": p_hp_bytes,
    }

    return id_i, pw_i, user_device, hp_state


# Phase 3: 3-pass login, mutual authentication, and key agreement
def run_handshake(id_i: bytes, pw_i: bytes, user_dev: dict, hp_state: dict):
    # Step 1: U_i -> HP
    t0 = time.perf_counter()
    a_p = xor_bytes(user_dev["M_a"], h(id_i + pw_i))
    hpw_p = h(pw_i + id_i + a_p)
    pid_p = h(id_i + a_p)
    v_p = h(user_dev["A_i"] + pid_p + hpw_p)
    if not hmac.compare_digest(v_p, user_dev["V_i"]):
        raise RuntimeError("Local login failed")

    b_i = xor_bytes(user_dev["C_i"], hpw_p)
    mk2_u, mk4_u, mk5_u, kk_u = derive_subkeys(b_i)

    r1_priv = ec.generate_private_key(ec.SECP256R1())
    r_i = point_to_bytes(r1_priv.public_key())
    k_i = r1_priv.exchange(ec.ECDH(), user_dev["P_hp"])
    t1 = ts_now()

    a_i = user_dev["A_i"]
    m1 = xor_bytes(h1(k_i + a_i), pid_p)
    m2 = hmac_sha256(mk2_u, a_i + r_i + k_i + pid_p + t1)
    msg1 = (r_i, a_i, m1, m2, t1)
    t_u1 = time.perf_counter() - t0

    # Step 2: HP -> U_i
    t0 = time.perf_counter()
    r_i_rx, a_i_rx, m1_rx, m2_rx, t1_rx = msg1
    if not ts_fresh(t1_rx):
        raise RuntimeError("Msg1 timestamp check failed")

    r_i_pub = point_from_bytes(r_i_rx)
    k_i_p = hp_state["x_hp"].exchange(ec.ECDH(), r_i_pub)
    pid_star = xor_bytes(h1(k_i_p + a_i_rx), m1_rx)

    b_i_p = h(a_i_rx + hp_state["h_ST"])
    mk2_hp, mk4_hp, mk5_hp, kk_hp = derive_subkeys(b_i_p)

    m2_p = hmac_sha256(mk2_hp, a_i_rx + r_i_rx + k_i_p + pid_star + t1_rx)
    if not hmac.compare_digest(m2_p, m2_rx):
        raise RuntimeError("M2 verification failed")

    pk_ml, sk_ml = mlkem_keygen()
    r2_priv = ec.generate_private_key(ec.SECP256R1())
    r_hp = point_to_bytes(r2_priv.public_key())
    k_hp = r2_priv.exchange(ec.ECDH(), r_i_pub)
    t2 = ts_now()

    m3 = xor_bytes(h3(pid_star + r_i_rx), r_hp)
    m4 = hmac_sha256(mk4_hp, a_i_rx + pid_star + r_i_rx + r_hp + k_hp + pk_ml + t2)
    msg2 = (m3, m4, pk_ml, t2)
    t_hp1 = time.perf_counter() - t0

    # Step 3: U_i -> HP
    t0 = time.perf_counter()
    m3_rx, m4_rx, pk_ml_rx, t2_rx = msg2
    if not ts_fresh(t2_rx):
        raise RuntimeError("Msg2 timestamp check failed")

    r_hp_p = xor_bytes(h3(pid_p + r_i), m3_rx)
    k_hp_p = r1_priv.exchange(ec.ECDH(), point_from_bytes(r_hp_p))

    m4_p = hmac_sha256(mk4_u, a_i + pid_p + r_i + r_hp_p + k_hp_p + pk_ml_rx + t2_rx)
    if not hmac.compare_digest(m4_p, m4_rx):
        raise RuntimeError("M4 verification failed")

    c_ml, k_ml = mlkem_encaps(pk_ml_rx)
    t3 = ts_now()

    ikm_u = a_i + pid_p + k_hp_p + k_ml + r_i + r_hp_p + pk_ml_rx
    sk_uh = derive_session_key(kk_u, ikm_u)
    m5 = hmac_sha256(mk5_u, ikm_u + c_ml + t2_rx + t3)
    del r1_priv, k_ml

    msg3 = (c_ml, m5, t3)
    t_u2 = time.perf_counter() - t0

    # Step 4: Final confirmation at HP
    t0 = time.perf_counter()
    c_ml_rx, m5_rx, t3_rx = msg3
    if not ts_fresh(t3_rx):
        raise RuntimeError("Msg3 timestamp check failed")

    k_ml_p = mlkem_decaps(c_ml_rx, sk_ml)
    ikm_hp = a_i_rx + pid_star + k_hp + k_ml_p + r_i_rx + r_hp + pk_ml

    m5_p = hmac_sha256(mk5_hp, ikm_hp + c_ml_rx + t2 + t3_rx)
    if not hmac.compare_digest(m5_p, m5_rx):
        raise RuntimeError("M5 verification failed")

    sk_hu = derive_session_key(kk_hp, ikm_hp)
    del r2_priv, sk_ml, k_ml_p
    t_hp2 = time.perf_counter() - t0

    assert ikm_u == ikm_hp
    assert hmac.compare_digest(sk_uh, sk_hu)

    sizes = {
        "Msg1": sum(len(x) for x in msg1),
        "Msg2": sum(len(x) for x in msg2),
        "Msg3": sum(len(x) for x in msg3),
    }
    sizes["Total"] = sizes["Msg1"] + sizes["Msg2"] + sizes["Msg3"]

    return (t_u1 + t_u2) * 1000.0, (t_hp1 + t_hp2) * 1000.0, sizes


def main():
    parser = argparse.ArgumentParser(description="Hybrid ECC + ML-KEM-512 AKA benchmark")
    parser.add_argument("--fast-iters", type=int, default=1000)
    parser.add_argument("--med-iters", type=int, default=200)
    parser.add_argument("--runs", type=int, default=50)
    args = parser.parse_args()

    print(f"Platform : {platform.system()} {platform.release()} ({platform.machine()})")
    print(f"CPU      : {platform.processor() or 'N/A'}")
    print(f"Python   : {platform.python_version()} | KEM: {KEM_NAME}")

    data = b"Hybrid_ECC_MLKEM512_IoMT_Benchmark_Payload_256bit"
    key = os.urandom(32)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)

    priv_a = ec.generate_private_key(ec.SECP256R1())
    priv_b = ec.generate_private_key(ec.SECP256R1())
    pub_b = priv_b.public_key()

    pk_ml, sk_ml = mlkem_keygen()
    ct_ml, _ = mlkem_encaps(pk_ml)

    t_h = measure(lambda: hashlib.sha256(data).digest(), args.fast_iters)
    t_hmac = measure(lambda: hmac_sha256(key, data), args.fast_iters)
    t_hkdf = measure(lambda: derive_session_key(key, data), args.fast_iters)
    t_ecc = measure(lambda: priv_a.exchange(ec.ECDH(), pub_b), args.med_iters)
    t_se = measure(lambda: aesgcm.encrypt(nonce, data, None), args.fast_iters)
    t_fe = t_ecc
    t_kk = measure(mlkem_keygen, args.med_iters)
    t_ke = measure(lambda: mlkem_encaps(pk_ml), args.med_iters)
    t_kd = measure(lambda: mlkem_decaps(ct_ml, sk_ml), args.med_iters)

    print("\n[Unit Execution Times (ms)]")
    print(f"  T_h    (SHA-256)          : {t_h:.4f} ms")
    print(f"  T_hmac (HMAC-SHA256)      : {t_hmac:.4f} ms")
    print(f"  T_hkdf (HKDF-SHA256)      : {t_hkdf:.4f} ms")
    print(f"  T_ecc  (ECC P-256 Mult)   : {t_ecc:.4f} ms")
    print(f"  T_se   (AES-256-GCM)      : {t_se:.4f} ms")
    print(f"  T_fe   (Fuzzy Ext. Rep)   : {t_fe:.4f} ms")
    print(f"  T_kk   (ML-KEM-512 KeyGen): {t_kk:.4f} ms")
    print(f"  T_ke   (ML-KEM-512 Encaps): {t_ke:.4f} ms")
    print(f"  T_kd   (ML-KEM-512 Decaps): {t_kd:.4f} ms")

    schemes = [
        ("Damir et al. [24]", 9 * t_h + t_kk + t_ke + t_kd + 2 * t_se, 9 * t_h + t_ke + t_kd + 2 * t_se),
        ("Seyhan et al. [25]", 3 * t_h + t_kk + t_kd, 3 * t_h + t_ke),
        ("Wen et al. [26]", 6 * t_h + t_kk + t_ke + t_kd + t_fe, 6 * t_h + t_ke + t_kd),
        ("Chen et al. [27]", 7 * t_h + t_kk + t_ke + t_kd, 5 * t_h + t_ke + t_kd),
        ("Ours (Hybrid)", 5 * t_h + 3 * t_hmac + t_hkdf + 3 * t_ecc + t_ke,
         4 * t_h + 3 * t_hmac + t_hkdf + 3 * t_ecc + t_kk + t_kd),
    ]

    print("\n[Analytical Computation Overhead (ms)]")
    print(f"  {'Scheme':<20} {'User (ms)':>11} {'Server (ms)':>12} {'Total (ms)':>11}")
    print("  " + "-" * 56)
    for name, u_ms, s_ms in schemes:
        print(f"  {name:<20} {u_ms:11.4f} {s_ms:12.4f} {u_ms + s_ms:11.4f}")

    id_i, pw_i, user_dev, hp_state = setup_and_register()
    u_times, hp_times = [], []
    sizes = None
    for _ in range(args.runs):
        tu, thp, sizes = run_handshake(id_i, pw_i, user_dev, hp_state)
        u_times.append(tu)
        hp_times.append(thp)

    avg_u = sum(u_times) / len(u_times)
    avg_hp = sum(hp_times) / len(hp_times)

    user_mem = (
        len(user_dev["C_i"]) + len(user_dev["A_i"]) + len(user_dev["V_i"])
        + len(user_dev["M_a"]) + len(user_dev["P_hp_bytes"])
    )
    hp_mem = len(hp_state["HID_hp"]) + len(hp_state["h_ST"]) + 32

    print(f"\n[End-to-End Simulation ({args.runs} runs avg)]")
    print(f"  User (U_i) Time : {avg_u:.4f} ms")
    print(f"  Server (HP) Time: {avg_hp:.4f} ms")
    print(f"  Total Time      : {avg_u + avg_hp:.4f} ms")
    print("  Status          : PASSED")

    print("\n[Communication and Storage]")
    print(f"  Msg1   : {sizes['Msg1']} bytes ({sizes['Msg1'] * 8:,} bits)")
    print(f"  Msg2   : {sizes['Msg2']} bytes ({sizes['Msg2'] * 8:,} bits)")
    print(f"  Msg3   : {sizes['Msg3']} bytes ({sizes['Msg3'] * 8:,} bits)")
    print(f"  Total  : {sizes['Total']:,} bytes ({sizes['Total'] * 8:,} bits)")
    print(f"  Storage: {user_mem} bytes (User) / {hp_mem} bytes (Server)")

    assert sizes["Msg1"] == 136
    assert sizes["Msg2"] == 872
    assert sizes["Msg3"] == 808
    assert sizes["Total"] == 1816
    assert user_mem == 160
    assert hp_mem == 96


if __name__ == "__main__":
    main()
