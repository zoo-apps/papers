# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib NIST FIPS 204 ML-DSA-65 reference implementation.

SECURITY NOTICE: This is an educational/reference implementation designed for
zero-dependency auditability and cross-language verification parity. It is NOT
constant-time hardened against timing or power side-channel attacks. Production
deployments MUST use a constant-time, audited FIPS 204 library (e.g., liboqs,
Rust `ml-dsa`, or `@noble/post-quantum`).
"""

from __future__ import annotations

import hashlib
import os
from typing import List, Tuple

# FIPS 204 Table 1 & Table 2 parameters for ML-DSA-65 (NIST Category 3)
Q = 8380417  # 2^23 - 2^13 + 1
N = 256
D = 13
TAU = 49
LAM_BYTES = 48  # lambda/4 = 192/4 bytes (384 bits) for c_tilde
GAMMA1 = 1 << 19  # 524288
GAMMA2 = (Q - 1) // 32  # 261888
K = 6
L = 5
ETA = 4
BETA = TAU * ETA  # 196
OMEGA = 55

# Encoded byte lengths (FIPS 204 Table 2)
PK_BYTES = 32 + 32 * K * 10  # 1952
SK_BYTES = 32 + 32 + 64 + 32 * ((L + K) * 4 + K * D)  # 4032
SIG_BYTES = LAM_BYTES + L * 32 * 20 + (OMEGA + K)  # 3309

# Derived bit widths
T1_BITS = 10  # bitlen(2^(23-13) - 1)
T0_BITS = D  # 13
ETA_BITS = 4  # bitlen(2*eta) = bitlen(8) = 4
Z_BITS = 20  # bitlen(2*gamma1 - 1) = bitlen(2^20 - 1) = 20
W1_BITS = 4  # bitlen((Q-1)/(2*gamma2) - 1) = bitlen(15) = 4
W1_MAX = (Q - 1) // (2 * GAMMA2)  # 16
INV_N = 8347681  # 256^-1 mod Q

# Precompute bit-reversed twiddle factors zetas[k] = 1753^BitRev8(k) mod Q (FIPS 204 Appendix B)
_ZETA_ROOT = 1753


def _bit_rev_8(x: int) -> int:
    return int(f"{x:08b}"[::-1], 2)


ZETAS: List[int] = [pow(_ZETA_ROOT, _bit_rev_8(k), Q) for k in range(N)]


def _mod_plus_minus(a: int, m: int) -> int:
    """Centered remainder in (-(m/2), m/2] per FIPS 204 Section 2.3."""
    r = a % m
    if r > m // 2:
        r -= m
    return r


def _inf_norm_poly(p: List[int]) -> int:
    return max(abs(_mod_plus_minus(c, Q)) for c in p)


def _inf_norm_vec(v: List[List[int]]) -> int:
    return max(_inf_norm_poly(p) for p in v)


def _hash_h(data: bytes, length: int) -> bytes:
    """FIPS 204 H(str, l) = SHAKE256(str, 8*l)."""
    return hashlib.shake_256(data).digest(length)


def _shake128_stream(seed: bytes, nbytes: int) -> bytes:
    return hashlib.shake_128(seed).digest(nbytes)


def _shake256_stream(seed: bytes, nbytes: int) -> bytes:
    return hashlib.shake_256(seed).digest(nbytes)


# ---------------------------------------------------------------------------
# NTT & polynomial ring arithmetic in Z_q[X]/(X^256 + 1)
# ---------------------------------------------------------------------------

def ntt(w: List[int]) -> List[int]:
    """FIPS 204 Algorithm 41 (NTT)."""
    a = [c % Q for c in w]
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < N:
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = (z * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j] = (a[j] + t) % Q
            start += 2 * length
        length >>= 1
    return a


def ntt_inv(w: List[int]) -> List[int]:
    """FIPS 204 Algorithm 42 (NTT^-1)."""
    a = [c % Q for c in w]
    m = 256
    length = 1
    while length < N:
        start = 0
        while start < N:
            m -= 1
            z = -ZETAS[m] % Q
            for j in range(start, start + length):
                t = a[j]
                a[j] = (t + a[j + length]) % Q
                a[j + length] = (z * (t - a[j + length])) % Q
            start += 2 * length
        length <<= 1
    return [(c * INV_N) % Q for c in a]


def _poly_add(a: List[int], b: List[int]) -> List[int]:
    return [(x + y) % Q for x, y in zip(a, b)]


def _poly_sub(a: List[int], b: List[int]) -> List[int]:
    return [(x - y) % Q for x, y in zip(a, b)]


def _poly_mul_ntt(a: List[int], b: List[int]) -> List[int]:
    return [(x * y) % Q for x, y in zip(a, b)]


def _vec_add(u: List[List[int]], v: List[List[int]]) -> List[List[int]]:
    return [_poly_add(a, b) for a, b in zip(u, v)]


def _vec_sub(u: List[List[int]], v: List[List[int]]) -> List[List[int]]:
    return [_poly_sub(a, b) for a, b in zip(u, v)]


def _vec_ntt(v: List[List[int]]) -> List[List[int]]:
    return [ntt(p) for p in v]


def _vec_ntt_inv(v: List[List[int]]) -> List[List[int]]:
    return [ntt_inv(p) for p in v]


def _mat_vec_mul_ntt(mat: List[List[List[int]]], vec: List[List[int]]) -> List[List[int]]:
    out = []
    for row in mat:
        acc = [0] * N
        for a, b in zip(row, vec):
            acc = [(acc[i] + a[i] * b[i]) % Q for i in range(N)]
        out.append(acc)
    return out


def _scalar_vec_mul_ntt(c_hat: List[int], vec_hat: List[List[int]]) -> List[List[int]]:
    return [_poly_mul_ntt(c_hat, v) for v in vec_hat]


# ---------------------------------------------------------------------------
# Rounding & hint algorithms (FIPS 204 Algorithms 35–40)
# ---------------------------------------------------------------------------

def _power2_round(r: int) -> Tuple[int, int]:
    """FIPS 204 Algorithm 35."""
    rp = r % Q
    r0 = _mod_plus_minus(rp, 1 << D)
    r1 = (rp - r0) >> D
    return r1, r0


def _decompose(r: int) -> Tuple[int, int]:
    """FIPS 204 Algorithm 36."""
    rp = r % Q
    two_g2 = 2 * GAMMA2
    r0 = _mod_plus_minus(rp, two_g2)
    if rp - r0 == Q - 1:
        return 0, r0 - 1
    return (rp - r0) // two_g2, r0


def _high_bits(r: int) -> int:
    return _decompose(r)[0]


def _low_bits(r: int) -> int:
    return _decompose(r)[1]


def _make_hint(z: int, r: int) -> int:
    """FIPS 204 Algorithm 39."""
    return 1 if _high_bits(r) != _high_bits(r + z) else 0


def _use_hint(h: int, r: int) -> int:
    """FIPS 204 Algorithm 40."""
    r1, r0 = _decompose(r)
    if h == 1:
        if r0 > 0:
            return (r1 + 1) % W1_MAX
        return (r1 - 1) % W1_MAX
    return r1


# ---------------------------------------------------------------------------
# Bit packing & encoding (FIPS 204 Algorithms 16–27)
# ---------------------------------------------------------------------------

def _bit_pack_unsigned(coeffs: List[int], bits: int) -> bytes:
    """Pack 256 non-negative integers of width `bits` LSB-first."""
    val = 0
    for i in range(N):
        val |= (coeffs[i] & ((1 << bits) - 1)) << (i * bits)
    return val.to_bytes((N * bits) // 8, "little")


def _bit_unpack_unsigned(data: bytes, bits: int) -> List[int]:
    val = int.from_bytes(data, "little")
    mask = (1 << bits) - 1
    return [(val >> (i * bits)) & mask for i in range(N)]


def _simple_bit_pack(w: List[int], bits: int) -> bytes:
    return _bit_pack_unsigned(w, bits)


def _simple_bit_unpack(data: bytes, bits: int) -> List[int]:
    return _bit_unpack_unsigned(data, bits)


def _bit_pack(w: List[int], a: int, b: int, bits: int) -> bytes:
    """FIPS 204 Algorithm 17: pack coeffs in [-a, b] as (b - w[i])."""
    return _bit_pack_unsigned([b - _mod_plus_minus(c, Q) if c > b or c < -a else b - c for c in w], bits)


def _bit_unpack(data: bytes, a: int, b: int, bits: int) -> List[int]:
    """FIPS 204 Algorithm 19."""
    vals = _bit_unpack_unsigned(data, bits)
    return [(b - v) % Q for v in vals]


def _pk_encode(rho: bytes, t1: List[List[int]]) -> bytes:
    out = bytearray(rho)
    for p in t1:
        out.extend(_simple_bit_pack(p, T1_BITS))
    return bytes(out)


def _pk_decode(pk: bytes) -> Tuple[bytes, List[List[int]]]:
    rho = pk[:32]
    stride = 32 * T1_BITS
    t1 = [_simple_bit_unpack(pk[32 + i * stride : 32 + (i + 1) * stride], T1_BITS) for i in range(K)]
    return rho, t1


def _sk_encode(
    rho: bytes,
    key_k: bytes,
    tr: bytes,
    s1: List[List[int]],
    s2: List[List[int]],
    t0: List[List[int]],
) -> bytes:
    out = bytearray(rho)
    out.extend(key_k)
    out.extend(tr)
    for p in s1:
        out.extend(_bit_pack(p, ETA, ETA, ETA_BITS))
    for p in s2:
        out.extend(_bit_pack(p, ETA, ETA, ETA_BITS))
    t0_bound = 1 << (D - 1)
    for p in t0:
        out.extend(_bit_pack(p, t0_bound - 1, t0_bound, T0_BITS))
    return bytes(out)


def _sk_decode(
    sk: bytes,
) -> Tuple[bytes, bytes, bytes, List[List[int]], List[List[int]], List[List[int]]]:
    off = 0
    rho = sk[off : off + 32]; off += 32
    key_k = sk[off : off + 32]; off += 32
    tr = sk[off : off + 64]; off += 64
    s_stride = 32 * ETA_BITS
    s1 = [_bit_unpack(sk[off + i * s_stride : off + (i + 1) * s_stride], ETA, ETA, ETA_BITS) for i in range(L)]
    off += L * s_stride
    s2 = [_bit_unpack(sk[off + i * s_stride : off + (i + 1) * s_stride], ETA, ETA, ETA_BITS) for i in range(K)]
    off += K * s_stride
    t0_stride = 32 * T0_BITS
    t0_bound = 1 << (D - 1)
    t0 = [
        _bit_unpack(sk[off + i * t0_stride : off + (i + 1) * t0_stride], t0_bound - 1, t0_bound, T0_BITS)
        for i in range(K)
    ]
    return rho, key_k, tr, s1, s2, t0


def _hint_bit_pack(h: List[List[int]]) -> bytes:
    """FIPS 204 Algorithm 20."""
    y = bytearray(OMEGA + K)
    idx = 0
    for i in range(K):
        for j in range(N):
            if h[i][j] != 0:
                y[idx] = j
                idx += 1
        y[OMEGA + i] = idx
    return bytes(y)


def _hint_bit_unpack(y: bytes) -> List[List[int]] | None:
    """FIPS 204 Algorithm 21 with strict canonicality checks."""
    h = [[0] * N for _ in range(K)]
    idx = 0
    for i in range(K):
        end = y[OMEGA + i]
        if end < idx or end > OMEGA:
            return None
        first = idx
        while idx < end:
            if idx > first and y[idx - 1] >= y[idx]:
                return None
            h[i][y[idx]] = 1
            idx += 1
    for i in range(idx, OMEGA):
        if y[i] != 0:
            return None
    return h


def _sig_encode(c_tilde: bytes, z: List[List[int]], h: List[List[int]]) -> bytes:
    out = bytearray(c_tilde)
    for p in z:
        out.extend(_bit_pack(p, GAMMA1 - 1, GAMMA1, Z_BITS))
    out.extend(_hint_bit_pack(h))
    return bytes(out)


def _sig_decode(sig: bytes) -> Tuple[bytes, List[List[int]], List[List[int]] | None]:
    c_tilde = sig[:LAM_BYTES]
    off = LAM_BYTES
    z_stride = 32 * Z_BITS
    z = [
        _bit_unpack(sig[off + i * z_stride : off + (i + 1) * z_stride], GAMMA1 - 1, GAMMA1, Z_BITS)
        for i in range(L)
    ]
    off += L * z_stride
    h = _hint_bit_unpack(sig[off : off + OMEGA + K])
    return c_tilde, z, h


def _w1_encode(w1: List[List[int]]) -> bytes:
    out = bytearray()
    for p in w1:
        out.extend(_simple_bit_pack(p, W1_BITS))
    return bytes(out)


# ---------------------------------------------------------------------------
# Sampling routines (FIPS 204 Algorithms 29–34)
# ---------------------------------------------------------------------------

def _rej_ntt_poly(seed: bytes) -> List[int]:
    """FIPS 204 Algorithm 30 (RejNTTPoly)."""
    # 256 coeffs * 3 bytes = 768 bytes min; 1024 bytes gives ample margin (~0% retry)
    buf_len = 1024
    while True:
        buf = _shake128_stream(seed, buf_len)
        a: List[int] = []
        pos = 0
        while len(a) < N and pos + 3 <= len(buf):
            b0, b1, b2 = buf[pos], buf[pos + 1], buf[pos + 2]
            pos += 3
            cand = b0 | (b1 << 8) | ((b2 & 0x7F) << 16)
            if cand < Q:
                a.append(cand)
        if len(a) == N:
            return a
        buf_len *= 2


def _rej_bounded_poly(seed: bytes) -> List[int]:
    """FIPS 204 Algorithm 31 (RejBoundedPoly) for eta=4."""
    buf_len = 512
    while True:
        buf = _shake256_stream(seed, buf_len)
        a: List[int] = []
        for byte in buf:
            z0 = byte & 0x0F
            z1 = byte >> 4
            if z0 < 9:
                a.append((ETA - z0) % Q)
            if z1 < 9 and len(a) < N:
                a.append((ETA - z1) % Q)
            if len(a) == N:
                return a
        buf_len *= 2


def _expand_a(rho: bytes) -> List[List[List[int]]]:
    """FIPS 204 Algorithm 32 (ExpandA)."""
    return [[_rej_ntt_poly(rho + bytes([s, r])) for s in range(L)] for r in range(K)]


def _expand_s(rho_prime: bytes) -> Tuple[List[List[int]], List[List[int]]]:
    """FIPS 204 Algorithm 33 (ExpandS)."""
    s1 = [_rej_bounded_poly(rho_prime + r.to_bytes(2, "little")) for r in range(L)]
    s2 = [_rej_bounded_poly(rho_prime + (r + L).to_bytes(2, "little")) for r in range(K)]
    return s1, s2


def _expand_mask(rho_prime: bytes, mu: int) -> List[List[int]]:
    """FIPS 204 Algorithm 34 (ExpandMask)."""
    c = 32 * Z_BITS  # 640 bytes per polynomial for gamma1 = 2^19
    out = []
    for r in range(L):
        v = _shake256_stream(rho_prime + (mu + r).to_bytes(2, "little"), c)
        out.append(_bit_unpack(v, GAMMA1 - 1, GAMMA1, Z_BITS))
    return out


def _sample_in_ball(c_tilde: bytes) -> List[int]:
    """FIPS 204 Algorithm 29 (SampleInBall)."""
    # Squeezing 512 bytes handles tau=49 rejections with overwhelming probability.
    buf_len = 512
    while True:
        buf = _shake256_stream(c_tilde, buf_len)
        signs = int.from_bytes(buf[:8], "little")
        pos = 8
        c = [0] * N
        sign_idx = 0
        ok = True
        for i in range(N - TAU, N):
            while True:
                if pos >= len(buf):
                    ok = False
                    break
                j = buf[pos]
                pos += 1
                if j <= i:
                    break
            if not ok:
                break
            c[i] = c[j]
            c[j] = (Q - 1) if ((signs >> sign_idx) & 1) else 1
            sign_idx += 1
        if ok:
            return c
        buf_len *= 2


# ---------------------------------------------------------------------------
# Internal & Pure FIPS 204 ML-DSA-65 API (Algorithms 1–3, 6–8)
# ---------------------------------------------------------------------------

def keygen_internal(xi: bytes) -> Tuple[bytes, bytes]:
    """FIPS 204 Algorithm 6 (ML-DSA.KeyGen_internal). Returns (pk, sk)."""
    if len(xi) != 32:
        raise ValueError(f"xi seed must be 32 bytes, got {len(xi)}")
    expanded = _hash_h(xi + bytes([K, L]), 128)
    rho = expanded[:32]
    rho_prime = expanded[32:96]
    key_k = expanded[96:128]

    a_hat = _expand_a(rho)
    s1, s2 = _expand_s(rho_prime)
    s1_hat = _vec_ntt(s1)
    t = _vec_add(_vec_ntt_inv(_mat_vec_mul_ntt(a_hat, s1_hat)), s2)

    t1: List[List[int]] = []
    t0: List[List[int]] = []
    for poly in t:
        p1, p0 = [], []
        for coeff in poly:
            c1, c0 = _power2_round(coeff)
            p1.append(c1)
            p0.append(c0)
        t1.append(p1)
        t0.append(p0)

    pk = _pk_encode(rho, t1)
    tr = _hash_h(pk, 64)
    sk = _sk_encode(rho, key_k, tr, s1, s2, t0)
    return pk, sk


def sign_internal(sk: bytes, m_prime: bytes, rnd: bytes) -> bytes:
    """FIPS 204 Algorithm 7 (ML-DSA.Sign_internal)."""
    if len(sk) != SK_BYTES:
        raise ValueError(f"ML-DSA-65 secret key must be {SK_BYTES} bytes, got {len(sk)}")
    if len(rnd) != 32:
        raise ValueError(f"rnd must be 32 bytes, got {len(rnd)}")

    rho, key_k, tr, s1, s2, t0 = _sk_decode(sk)
    s1_hat = _vec_ntt(s1)
    s2_hat = _vec_ntt(s2)
    t0_hat = _vec_ntt(t0)
    a_hat = _expand_a(rho)

    mu = _hash_h(tr + m_prime, 64)
    rho_double_prime = _hash_h(key_k + rnd + mu, 64)

    kappa = 0
    while True:
        y = _expand_mask(rho_double_prime, kappa)
        kappa += L
        w = _vec_ntt_inv(_mat_vec_mul_ntt(a_hat, _vec_ntt(y)))
        w1 = [[_high_bits(c) for c in poly] for poly in w]
        c_tilde = _hash_h(mu + _w1_encode(w1), LAM_BYTES)
        c = _sample_in_ball(c_tilde)
        c_hat = ntt(c)

        cs1 = _vec_ntt_inv(_scalar_vec_mul_ntt(c_hat, s1_hat))
        cs2 = _vec_ntt_inv(_scalar_vec_mul_ntt(c_hat, s2_hat))
        z = _vec_add(y, cs1)
        if _inf_norm_vec(z) >= GAMMA1 - BETA:
            continue

        r0 = [[_low_bits(wc - sc) for wc, sc in zip(wp, sp)] for wp, sp in zip(w, cs2)]
        if _inf_norm_vec(r0) >= GAMMA2 - BETA:
            continue

        ct0 = _vec_ntt_inv(_scalar_vec_mul_ntt(c_hat, t0_hat))
        if _inf_norm_vec(ct0) >= GAMMA2:
            continue

        h: List[List[int]] = []
        ones = 0
        for ct0_p, w_p, cs2_p in zip(ct0, w, cs2):
            hp = []
            for ct0_c, w_c, cs2_c in zip(ct0_p, w_p, cs2_p):
                bit = _make_hint((-ct0_c) % Q, (w_c - cs2_c + ct0_c) % Q)
                hp.append(bit)
                ones += bit
            h.append(hp)
        if ones > OMEGA:
            continue

        return _sig_encode(c_tilde, z, h)


def verify_internal(pk: bytes, m_prime: bytes, sig: bytes) -> bool:
    """FIPS 204 Algorithm 8 (ML-DSA.Verify_internal)."""
    if len(pk) != PK_BYTES or len(sig) != SIG_BYTES:
        return False

    rho, t1 = _pk_decode(pk)
    c_tilde, z, h = _sig_decode(sig)
    if h is None:
        return False

    if _inf_norm_vec(z) >= GAMMA1 - BETA:
        return False

    a_hat = _expand_a(rho)
    tr = _hash_h(pk, 64)
    mu = _hash_h(tr + m_prime, 64)
    c = _sample_in_ball(c_tilde)
    c_hat = ntt(c)
    z_hat = _vec_ntt(z)

    # A*z - c*t1*2^d in NTT domain
    az = _mat_vec_mul_ntt(a_hat, z_hat)
    t1_scaled = [[(coeff << D) % Q for coeff in poly] for poly in t1]
    ct1 = _scalar_vec_mul_ntt(c_hat, _vec_ntt(t1_scaled))
    w_approx = _vec_ntt_inv(_vec_sub(az, ct1))

    w1_prime = [
        [_use_hint(hb, wa) for hb, wa in zip(hp, wp)]
        for hp, wp in zip(h, w_approx)
    ]
    c_tilde_prime = _hash_h(mu + _w1_encode(w1_prime), LAM_BYTES)
    return c_tilde_prime == c_tilde


def keygen(seed: bytes | None = None) -> Tuple[bytes, bytes]:
    """FIPS 204 Algorithm 1 (ML-DSA.KeyGen)."""
    xi = os.urandom(32) if seed is None else seed
    return keygen_internal(xi)


def sign(
    sk: bytes,
    message: bytes,
    context: bytes = b"",
    rnd: bytes | None = None,
) -> bytes:
    """FIPS 204 Algorithm 2 (pure ML-DSA.Sign). Pass rnd=bytes(32) for deterministic mode."""
    if len(context) > 255:
        raise ValueError(f"ML-DSA context must be <= 255 bytes, got {len(context)}")
    m_prime = b"\x00" + bytes([len(context)]) + context + message
    eff_rnd = os.urandom(32) if rnd is None else rnd
    return sign_internal(sk, m_prime, eff_rnd)


def verify(
    pk: bytes,
    message: bytes,
    sig: bytes,
    context: bytes = b"",
) -> bool:
    """FIPS 204 Algorithm 3 (pure ML-DSA.Verify)."""
    if len(context) > 255:
        return False
    m_prime = b"\x00" + bytes([len(context)]) + context + message
    return verify_internal(pk, m_prime, sig)
