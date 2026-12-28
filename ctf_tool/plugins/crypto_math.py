"""Advanced pure-Python cryptography solvers: MT19937, AES-GCM GHASH, ECC DLP/Pohlig-Hellman, LLL, and optional SymPy/Sage backends."""

from __future__ import annotations

import hashlib
import importlib.util
import math
import operator
import random
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

from ctf_tool.core.executor import run_python_solver_isolated
from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import Finding


# ---------------------------------------------------------------------------
# 1. MT19937 State Recovery (Python `random` compatible)
# ---------------------------------------------------------------------------

def _unright_xor(val: int, shift: int) -> int:
    res = val
    for _ in range(32 // shift + 1):
        res = val ^ (res >> shift)
    return res & 0xFFFFFFFF


def _unleft_xor_mask(val: int, shift: int, mask: int) -> int:
    res = val
    for _ in range(32 // shift + 1):
        res = val ^ ((res << shift) & mask)
    return res & 0xFFFFFFFF


def mt19937_untemper(y: int) -> int:
    """Invert MT19937's tempering transform on a 32-bit output word."""
    y &= 0xFFFFFFFF
    y = _unright_xor(y, 18)
    y = _unleft_xor_mask(y, 15, 0xEFC60000)
    y = _unleft_xor_mask(y, 7, 0x9D2C5680)
    y = _unright_xor(y, 11)
    return y & 0xFFFFFFFF


def recover_mt19937_predictor(outputs: list[int]) -> tuple[random.Random, int] | None:
    """Recover Python `random.Random` state from >= 624 consecutive 32-bit outputs."""
    if len(outputs) < 624:
        return None
    for start in range(0, min(len(outputs) - 624 + 1, 16)):
        state = [mt19937_untemper(outputs[start + i]) for i in range(624)]
        rng = random.Random()
        rng.setstate((3, tuple(state + [624]), None))
        # Verify remaining outputs after the 624-word window if present
        tail = outputs[start + 624 :]
        if all(rng.getrandbits(32) == exp for exp in tail[:16]):
            return rng, start
    return None


def solve_mt19937_text(text: str) -> list[Finding]:
    """Detect >= 624 consecutive 32-bit integers and reconstruct MT19937 PRNG state."""
    nums = [int(tok) for tok in re.findall(r"\b\d{1,10}\b", text)]
    words32 = [n for n in nums if 0 <= n < (1 << 32)]
    if len(words32) < 624:
        return []
    recovered = recover_mt19937_predictor(words32)
    if recovered is None:
        return []
    rng, offset = recovered
    next_vals = [rng.getrandbits(32) for _ in range(3)]
    return [
        Finding(
            plugin="crypto",
            title="MT19937 PRNG internal state recovered",
            detail=f"Recovered 624-word MT19937 state at offset {offset}; next 32-bit outputs={next_vals}",
            confidence="high",
            data={"offset": offset, "next_32bit_outputs": next_vals},
        )
    ]


# ---------------------------------------------------------------------------
# 2. AES-GCM Forbidden Attack (GF(2^128) Authentication Key H Recovery)
# ---------------------------------------------------------------------------

_GCM_R = 0xE1000000000000000000000000000000  # x^128 + x^7 + x^2 + x + 1 in NIST bit-order


def gf128_mul(x: int, y: int) -> int:
    """Multiply two 128-bit elements in NIST SP 800-38D GF(2^128)."""
    z = 0
    v = x
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= _GCM_R
    return z


def gf128_pow(x: int, exp: int) -> int:
    """Exponentiate x^exp in GF(2^128)."""
    res = 1 << 127  # multiplicative identity 1 = bit 0 in NIST big-endian polynomial order
    base = x
    e = exp
    while e > 0:
        if e & 1:
            res = gf128_mul(res, base)
        base = gf128_mul(base, base)
        e >>= 1
    return res


def gf128_inv(x: int) -> int:
    """Multiplicative inverse x^(2^128 - 2) in GF(2^128)."""
    if x == 0:
        raise ZeroDivisionError("Zero has no inverse in GF(2^128)")
    return gf128_pow(x, (1 << 128) - 2)


def gcm_ghash_blocks(h_int: int, blocks: list[int]) -> int:
    """Evaluate Horner GHASH: sum_{i} B_i * H^{len - i}."""
    acc = 0
    for blk in blocks:
        acc = gf128_mul(acc ^ blk, h_int)
    return acc


def recover_gcm_h_one_block_reuse(c1: bytes, t1: bytes, c2: bytes, t2: bytes) -> int | None:
    """Recover GHASH key H when two 1-block ciphertexts of same length share key & nonce (AAD equal)."""
    if len(c1) != 16 or len(c2) != 16 or len(t1) != 16 or len(t2) != 16 or c1 == c2:
        return None
    # With equal AAD & length L: T1^T2 = (C1^C2) * H^2 (since length block uses H^1 and cancels!)
    dc = int.from_bytes(bytes(a ^ b for a, b in zip(c1, c2)), "big")
    dt = int.from_bytes(bytes(a ^ b for a, b in zip(t1, t2)), "big")
    h_sq = gf128_mul(dt, gf128_inv(dc))
    # In characteristic 2, Frobenius squaring inverse is x^(2^127)
    return gf128_pow(h_sq, 1 << 127)


def solve_aes_gcm_text(text: str) -> list[Finding]:
    """Detect labeled AES-GCM nonce reuse pairs (c1/t1/c2/t2 hex) and recover H."""
    pat = re.compile(r"\b(c1|c2|t1|t2)\b\s*[:=]\s*['\"]?(?:0x)?([0-9a-fA-F]{32})['\"]?", re.IGNORECASE)
    vals = {m.group(1).lower(): bytes.fromhex(m.group(2)) for m in pat.finditer(text)}
    if not {"c1", "c2", "t1", "t2"} <= set(vals):
        return []
    h_int = recover_gcm_h_one_block_reuse(vals["c1"], vals["t1"], vals["c2"], vals["t2"])
    if h_int is None:
        return []
    h_hex = h_int.to_bytes(16, "big").hex()
    return [
        Finding(
            plugin="crypto",
            title="AES-GCM Forbidden Attack recovered GHASH key H",
            detail=f"Recovered authentication key H={h_hex} from same-nonce pair",
            confidence="high",
            data={"gcm_h": h_hex},
        )
    ]


# ---------------------------------------------------------------------------
# 3. Elliptic Curve Arithmetic, BSGS & Smooth-Order Pohlig-Hellman
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class ShortWeierstrassCurve:
    """Short Weierstrass curve y^2 = x^3 + a*x + b (mod p)."""

    p: int
    a: int
    b: int

    def add(self, P: tuple[int, int] | None, Q: tuple[int, int] | None) -> tuple[int, int] | None:
        if P is None:
            return Q
        if Q is None:
            return P
        x1, y1 = P
        x2, y2 = Q
        if x1 == x2 and (y1 + y2) % self.p == 0:
            return None
        if P == Q:
            lam = ((3 * x1 * x1 + self.a) * pow((2 * y1) % self.p, -1, self.p)) % self.p
        else:
            lam = ((y2 - y1) * pow((x2 - x1) % self.p, -1, self.p)) % self.p
        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return (x3, y3)

    def mul(self, k: int, P: tuple[int, int] | None) -> tuple[int, int] | None:
        res: tuple[int, int] | None = None
        addend = P
        n = k
        while n > 0:
            if n & 1:
                res = self.add(res, addend)
            addend = self.add(addend, addend)
            n >>= 1
        return res


def ecc_bsgs(
    curve: ShortWeierstrassCurve,
    G: tuple[int, int],
    Q: tuple[int, int],
    order_bound: int,
) -> int | None:
    """Baby-Step Giant-Step for E(F_p) discrete log Q = k*G with k < order_bound."""
    if order_bound <= 0 or order_bound > 1_000_000_000:
        return None
    m = math.isqrt(order_bound) + 1
    if m > 100_000:
        return None
    table: dict[tuple[int, int] | None, int] = {}
    cur: tuple[int, int] | None = None
    for j in range(m):
        table.setdefault(cur, j)
        cur = curve.add(cur, G)
    neg_mG = curve.mul(m, (G[0], (-G[1]) % curve.p))
    gamma: tuple[int, int] | None = Q
    for i in range(m + 1):
        if gamma in table:
            k = i * m + table[gamma]
            if curve.mul(k, G) == Q:
                return k
        gamma = curve.add(gamma, neg_mG)
    return None


def _small_factor_dict(n: int, limit: int = 100_000) -> dict[int, int] | None:
    factors: dict[int, int] = {}
    rem = n
    d = 2
    while d * d <= rem and d <= limit:
        while rem % d == 0:
            factors[d] = factors.get(d, 0) + 1
            rem //= d
        d += 1 if d == 2 else 2
    if rem > 1:
        if rem > limit * limit:
            return None
        factors[rem] = factors.get(rem, 0) + 1
    return factors


def solve_ecc_pohlig_hellman(
    curve: ShortWeierstrassCurve,
    G: tuple[int, int],
    Q: tuple[int, int],
    order: int,
) -> int | None:
    """Solve Q = k*G on E(F_p) when the curve/subgroup order is smooth."""
    facs = _small_factor_dict(order)
    if not facs:
        return None
    congruences: list[tuple[int, int]] = []
    for prime, exp in facs.items():
        if prime > 200_000:
            return None
        pe = prime ** exp
        g_sub = curve.mul(order // pe, G)
        q_sub = curve.mul(order // pe, Q)
        # Solve digit-by-digit mod prime^exp
        xk = 0
        g_base = curve.mul(prime ** (exp - 1), g_sub)
        if g_base is None:
            return None
        for idx in range(exp):
            t = curve.mul(xk, g_sub)
            neg_t = (t[0], (-t[1]) % curve.p) if t is not None else None
            diff = curve.add(q_sub, neg_t)
            h_i = curve.mul(prime ** (exp - 1 - idx), diff)
            d_i = 0 if h_i is None else ecc_bsgs(curve, g_base, h_i, prime)
            if d_i is None:
                return None
            xk += d_i * (prime ** idx)
        congruences.append((xk, pe))

    # CRT combine
    x_ans = 0
    mod_total = order
    for rem, mod_i in congruences:
        m_rest = mod_total // mod_i
        inv = pow(m_rest, -1, mod_i)
        x_ans = (x_ans + rem * m_rest * inv) % mod_total
    return x_ans if curve.mul(x_ans, G) == Q else None


def solve_ecc_text(text: str) -> list[Finding]:
    """Parse labeled short-Weierstrass parameters (p, a, b, gx, gy, qx, qy, order) and solve DLP."""
    pat = re.compile(r"\b(p|a|b|gx|gy|qx|qy|order|n)\b\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
    vals: dict[str, int] = {}
    for m in pat.finditer(text):
        tok = m.group(2)
        vals[m.group(1).lower()] = int(tok, 16) if tok.lower().startswith("0x") else int(tok)
    if not {"p", "a", "b", "gx", "gy", "qx", "qy"} <= set(vals):
        return []
    curve = ShortWeierstrassCurve(vals["p"], vals["a"] % vals["p"], vals["b"] % vals["p"])
    G = (vals["gx"] % vals["p"], vals["gy"] % vals["p"])
    Q = (vals["qx"] % vals["p"], vals["qy"] % vals["p"])
    order = vals.get("order") or vals.get("n")
    k: int | None = None
    method = ""
    if order and order > 1:
        if order == curve.p:
            return [
                Finding(
                    plugin="crypto",
                    title="Anomalous ECC curve detected (order == p, Smart's attack applicable)",
                    detail=f"p={curve.p}, a={curve.a}, b={curve.b}",
                    confidence="medium",
                )
            ]
        k = solve_ecc_pohlig_hellman(curve, G, Q, order)
        method = "Pohlig-Hellman"
    if k is None:
        k = ecc_bsgs(curve, G, Q, 100_000)
        method = "BSGS"
    if k is None:
        return []
    return [
        Finding(
            plugin="crypto",
            title=f"ECC discrete logarithm solved ({method})",
            detail=f"Scalar multiplier k={k} satisfies Q = k*G mod {curve.p}",
            confidence="high",
            data={"k": str(k)},
        )
    ]


# ---------------------------------------------------------------------------
# 4. Exact Pure-Python LLL Lattice Reduction & Merkle-Hellman Knapsack Solver
# ---------------------------------------------------------------------------

def lll_reduce(basis: list[list[int]], delta: float = 0.75) -> list[list[int]]:
    """LLL lattice basis reduction using exact Fraction Gram-Schmidt orthogonalization."""
    if not basis:
        return []
    n = len(basis)
    m = len(basis[0])
    B = [list(row) for row in basis]
    delta_f = Fraction(delta).limit_denominator(1000)

    def _gram_schmidt() -> tuple[list[list[Fraction]], list[list[Fraction]], list[Fraction]]:
        ortho: list[list[Fraction]] = [[Fraction(0)] * m for _ in range(n)]
        mu: list[list[Fraction]] = [[Fraction(0)] * n for _ in range(n)]
        norm_sq: list[Fraction] = [Fraction(0)] * n
        for i in range(n):
            vec = [Fraction(x) for x in B[i]]
            for j in range(i):
                if norm_sq[j] > 0:
                    dot = sum(Fraction(B[i][t]) * ortho[j][t] for t in range(m))
                    mu[i][j] = dot / norm_sq[j]
                    vec = [vec[t] - mu[i][j] * ortho[j][t] for t in range(m)]
            ortho[i] = vec
            norm_sq[i] = sum(v * v for v in vec)
        return ortho, mu, norm_sq

    _, mu, norm_sq = _gram_schmidt()
    k = 1
    steps = 0
    while k < n and steps < 5000:
        steps += 1
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                q = round(mu[k][j])
                if q != 0:
                    B[k] = [B[k][t] - q * B[j][t] for t in range(m)]
                    _, mu, norm_sq = _gram_schmidt()
        if norm_sq[k] >= (delta_f - mu[k][k - 1] * mu[k][k - 1]) * norm_sq[k - 1]:
            k += 1
        else:
            B[k], B[k - 1] = B[k - 1], B[k]
            _, mu, norm_sq = _gram_schmidt()
            k = max(k - 1, 1)
    return B


def solve_knapsack_lll(weights: list[int], target_sum: int) -> list[int] | None:
    """Solve subset-sum / Merkle-Hellman knapsack via CJLOSS LLL reduction."""
    n = len(weights)
    if not (2 <= n <= 40):
        return None
    # CJLOSS embedding maps bit x_i in {0,1} -> y_i = 2*x_i - 1 in {-1, +1}
    scale = max(1 << 10, n * n * 16)
    mat: list[list[int]] = []
    for i, w in enumerate(weights):
        row = [0] * (n + 1)
        row[i] = 2
        row[n] = w * scale
        mat.append(row)
    last = [1] * n + [target_sum * scale]
    mat.append(last)

    reduced = lll_reduce(mat, delta=0.99)
    for vec in reduced:
        if vec[-1] == 0:
            # Check either x_i = (1 - vec[i]) // 2 or (1 + vec[i]) // 2
            for sign in (-1, 1):
                if all(v in (-1, 1) for v in vec[:-1]):
                    bits = [(1 + sign * v) // 2 for v in vec[:-1]]
                    if sum(b * w for b, w in zip(bits, weights)) == target_sum:
                        return bits
    return None


# ---------------------------------------------------------------------------
# 5. Optional SymPy / SageMath Integration Bridges
# ---------------------------------------------------------------------------

def backend_capabilities() -> dict[str, bool]:
    """Report availability of optional external CAS/SMT math backends."""
    return {
        "z3": importlib.util.find_spec("z3") is not None,
        "sympy": importlib.util.find_spec("sympy") is not None,
        "pycryptodome": importlib.util.find_spec("Crypto") is not None,
        "sage": shutil.which("sage") is not None,
    }


def sympy_factor_int(n: int, limit: int = 1_000_000) -> list[int] | None:
    """Factor medium-size integers (up to ~140 bits) using SymPy's factorint engine."""
    if n <= 1 or n.bit_length() > 160 or importlib.util.find_spec("sympy") is None:
        return None
    try:
        import sympy as sp

        fac_dict = sp.factorint(n, limit=limit)
    except Exception:
        return None
    factors: list[int] = []
    prod = 1
    for p, exp in fac_dict.items():
        p_int = int(p)
        factors.extend([p_int] * int(exp))
        prod *= p_int ** int(exp)
    if prod != n or len(factors) < 2:
        return None
    return sorted(factors)


def _binomial(n: int, k: int) -> int:
    return math.comb(n, k)


def coppersmith_univariate_small_roots(
    poly_coeffs_low_to_high: list[int],
    modulus: int,
    bound_x: int,
    lattice_m: int = 3,
    lattice_t: int = 2,
) -> list[int]:
    """Howgrave-Graham univariate Coppersmith attack via LLL for small roots f(x) ≡ 0 (mod N)."""
    d = len(poly_coeffs_low_to_high) - 1
    if d < 1 or modulus <= 1 or bound_x < 1:
        return []
    # Build shift polynomials g_{u,v}(x) = N^(m-v) * x^u * f(x)^v over Z
    # Simple reliable formulation for small d (2..5)
    c_mod = [c % modulus for c in poly_coeffs_low_to_high]
    lead = c_mod[-1]
    if math.gcd(lead, modulus) != 1:
        return []
    inv_lead = pow(lead, -1, modulus)
    f_monic = [(c * inv_lead) % modulus for c in c_mod]

    def poly_mul(a: list[int], b: list[int]) -> list[int]:
        res = [0] * (len(a) + len(b) - 1)
        for i, ca in enumerate(a):
            for j, cb in enumerate(b):
                res[i + j] += ca * cb
        return res

    def poly_pow(p: list[int], k: int) -> list[int]:
        res = [1]
        for _ in range(k):
            res = poly_mul(res, p)
        return res

    polys: list[list[int]] = []
    for k in range(lattice_m):
        fk = poly_pow(f_monic, k)
        nk = modulus ** (lattice_m - k)
        for i in range(d):
            shift = [0] * i + [c * nk for c in fk]
            polys.append(shift)
    fm = poly_pow(f_monic, lattice_m)
    for i in range(lattice_t):
        polys.append([0] * i + list(fm))

    dim = max(len(p) for p in polys)
    basis: list[list[int]] = []
    for p in polys:
        row = [0] * dim
        for j, coeff in enumerate(p):
            row[j] = coeff * (bound_x ** j)
        basis.append(row)

    reduced = lll_reduce(basis)
    roots: list[int] = []
    for row in reduced[:3]:
        # Unscale by bound_x^j
        unscaled: list[int] = []
        valid = True
        for j, val in enumerate(row):
            scale = bound_x ** j
            if val % scale != 0:
                valid = False
                break
            unscaled.append(val // scale)
        while unscaled and unscaled[-1] == 0:
            unscaled.pop()
        if not valid or len(unscaled) < 2:
            continue
        for r in sympy_solve_integer_roots(unscaled):
            val_at_r = sum(c * (r ** idx) for idx, c in enumerate(poly_coeffs_low_to_high)) % modulus
            if val_at_r == 0 and r not in roots:
                roots.append(r)
    return sorted(roots)


def _berlekamp_massey_gf2(bits: list[int]) -> list[int]:
    """Minimal LFSR connection polynomial over GF(2) using Berlekamp-Massey."""
    n = len(bits)
    c = [0] * n
    b = [0] * n
    c[0] = 1
    b[0] = 1
    L = 0
    m = -1
    for i in range(n):
        discrepancy = bits[i]
        for j in range(1, L + 1):
            discrepancy ^= c[j] & bits[i - j]
        if discrepancy:
            t = list(c)
            shift = i - m
            for j in range(n - shift):
                c[j + shift] ^= b[j]
            if 2 * L <= i:
                L = i + 1 - L
                b = t
                m = i
    return c[: L + 1]


def solve_lfsr_known_plaintext(
    data: bytes,
    matcher: FlagMatcher,
    source: str = "binary",
) -> list[Finding]:
    """Recover GF(2) LFSR keystream via Berlekamp-Massey when data starts with a known magic/flag header."""
    if len(data) < 20 or len(data) > 512 * 1024:
        return []
    cribs: list[tuple[str, bytes]] = [
        ("PNG", b"\x89PNG\r\n\x1a\n"),
        ("PDF", b"%PDF-1."),
        ("ZIP", b"PK\x03\x04"),
        ("GZIP", b"\x1f\x8b\x08\x00"),
    ]
    for pfx in ("flag{", "CTF{", "csaw{", "CSAW{", "picoCTF{", "wctf{", "actf{"):
        if len(pfx) >= 4:
            cribs.append((f"flag:{pfx}", pfx.encode("ascii")))

    findings: list[Finding] = []
    for label, crib in cribs:
        ks_known = bytes(d ^ p for d, p in zip(data, crib))
        bits: list[int] = []
        for byte_val in ks_known:
            for bit_idx in range(8):
                bits.append((byte_val >> bit_idx) & 1)
        poly = _berlekamp_massey_gf2(bits)
        deg = len(poly) - 1
        max_valid_deg = min(24, max(2, (len(bits) - 8) // 2))
        if not (2 <= deg <= max_valid_deg):
            continue
        # Generate full keystream using recovered recurrence
        gen_bits = list(bits[:deg])
        total_bits = len(data) * 8
        for i in range(deg, total_bits):
            nxt = 0
            for j in range(1, deg + 1):
                if poly[j]:
                    nxt ^= gen_bits[i - j]
            gen_bits.append(nxt)
        pt = bytearray(len(data))
        for i in range(len(data)):
            kb = 0
            for bit_idx in range(8):
                kb |= gen_bits[i * 8 + bit_idx] << bit_idx
            pt[i] = data[i] ^ kb
        pt_bytes = bytes(pt)
        text = pt_bytes.decode("latin-1")
        flags = matcher.find_flags(text)
        printable = sum(1 for c in pt_bytes if 32 <= c <= 126 or c in (9, 10, 13)) / len(pt_bytes)
        magic_verified = (
            (label == "PNG" and b"IHDR" in pt_bytes[:24])
            or (label == "PDF" and (b"obj" in pt_bytes or b"%%EOF" in pt_bytes))
            or (label == "ZIP" and (b"PK\x01\x02" in pt_bytes or b"PK\x05\x06" in pt_bytes))
            or (label == "GZIP" and b"DEFLATE" not in label and len(pt_bytes) >= 18)
        )
        if label == "GZIP":
            import zlib as _zl

            try:
                inner_gz = _zl.decompress(pt_bytes, 16 + _zl.MAX_WBITS)
                flags.extend(matcher.find_flags_bytes(inner_gz))
                magic_verified = True
            except _zl.error:
                magic_verified = False

        if flags or magic_verified or printable >= 0.90:
            findings.append(
                Finding(
                    plugin="crypto",
                    title=f"GF(2) LFSR stream recovered via Berlekamp-Massey (deg={deg}, crib={label})",
                    detail=f"[{source}] {text[:160]!r}",
                    confidence="high" if flags or printable >= 0.9 else "medium",
                    flag_candidate=flags[0] if flags else None,
                    data={"lfsr_degree": deg, "poly": poly, "crib": label},
                )
            )
            if flags:
                break
    return findings


def _parse_bytes_expr(expr: str) -> bytes | None:
    expr = expr.strip()
    m_hex = re.fullmatch(r"bytes\.fromhex\(\s*['\"]([0-9a-fA-F]+)['\"]\s*\)", expr)
    if m_hex and len(m_hex.group(1)) % 2 == 0:
        return bytes.fromhex(m_hex.group(1))
    m_lit = re.fullmatch(r"b(['\"])(.*?)\1", expr)
    if m_lit:
        try:
            return m_lit.group(2).encode("latin-1").decode("unicode_escape").encode("latin-1")
        except Exception:
            return m_lit.group(2).encode("latin-1")
    m_bare_hex = re.fullmatch(r"['\"]([0-9a-fA-F]{16,4096})['\"]", expr)
    if m_bare_hex and len(m_bare_hex.group(1)) % 2 == 0:
        return bytes.fromhex(m_bare_hex.group(1))
    return None


def solve_symmetric_cipher_params(
    text: str,
    matcher: FlagMatcher,
    extra_blobs: list[tuple[str, bytes]] | None = None,
    source: str = "inline",
) -> list[Finding]:
    """Decrypt AES/DES3/ChaCha20/RC4 ciphertexts using PyCryptodome when key/IV/ct appear in challenge files."""
    if importlib.util.find_spec("Crypto") is None:
        return []
    from Crypto.Cipher import AES, ARC4, DES3, ChaCha20
    from Crypto.Util.Padding import unpad

    keys: list[bytes] = []
    ivs: list[bytes] = []
    cts: list[bytes] = []

    assign_re = re.compile(
        r"\b(key|k|aes_key|secret|iv|nonce|ct|ciphertext|enc|encrypted|cipher)\b\s*[:=]\s*([^\r\n;#]+)",
        re.IGNORECASE,
    )
    for m in assign_re.finditer(text):
        var_name = m.group(1).lower()
        val_bytes = _parse_bytes_expr(m.group(2))
        if val_bytes is None:
            # Also try pure base64 inside quotes for ciphertext
            m_b64 = re.fullmatch(r"['\"]([A-Za-z0-9+/=]{16,4096})['\"]", m.group(2).strip())
            if m_b64:
                import base64 as _b64

                try:
                    val_bytes = _b64.b64decode(m_b64.group(1))
                except Exception:
                    val_bytes = None
        if val_bytes is None:
            continue
        if var_name in ("key", "k", "aes_key", "secret") and val_bytes not in keys:
            keys.append(val_bytes)
        elif var_name in ("iv", "nonce") and val_bytes not in ivs:
            ivs.append(val_bytes)
        elif var_name in ("ct", "ciphertext", "enc", "encrypted", "cipher") and val_bytes not in cts:
            cts.append(val_bytes)

    if extra_blobs:
        for fname, blob in extra_blobs:
            low = fname.lower()
            if 8 <= len(blob) <= 32 and ("key" in low or "secret" in low) and blob not in keys:
                keys.append(blob)
            elif len(blob) in (8, 12, 16) and ("iv" in low or "nonce" in low) and blob not in ivs:
                ivs.append(blob)
            elif 16 <= len(blob) <= 65536 and any(tok in low for tok in ("ct", "enc", "cipher", "flag", ".bin")):
                if blob not in cts:
                    cts.append(blob)

    if not keys or not cts:
        return []

    findings: list[Finding] = []
    ivs_try = ivs or [b"\x00" * 16, b"\x00" * 8]
    for key in keys[:4]:
        for ct in cts[:4]:
            pt_candidates: list[tuple[str, bytes]] = []
            if len(key) in (16, 24, 32):
                if len(ct) % 16 == 0:
                    try:
                        pt_candidates.append(("AES-ECB", AES.new(key, AES.MODE_ECB).decrypt(ct)))
                    except ValueError:
                        pass
                    for iv in ivs_try:
                        if len(iv) == 16:
                            try:
                                pt_candidates.append(("AES-CBC", AES.new(key, AES.MODE_CBC, iv=iv).decrypt(ct)))
                            except ValueError:
                                pass
                for iv in ivs_try:
                    if len(iv) == 16:
                        try:
                            pt_candidates.append(("AES-CFB", AES.new(key, AES.MODE_CFB, iv=iv).decrypt(ct)))
                            pt_candidates.append(("AES-OFB", AES.new(key, AES.MODE_OFB, iv=iv).decrypt(ct)))
                            pt_candidates.append(("AES-CTR", AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=iv).decrypt(ct)))
                        except ValueError:
                            pass
                    elif 8 <= len(iv) <= 15:
                        try:
                            pt_candidates.append(("AES-CTR", AES.new(key, AES.MODE_CTR, nonce=iv).decrypt(ct)))
                        except ValueError:
                            pass
                if len(key) == 32:
                    for iv in ivs_try:
                        if len(iv) in (8, 12, 24):
                            try:
                                pt_candidates.append(("ChaCha20", ChaCha20.new(key=key, nonce=iv).decrypt(ct)))
                            except ValueError:
                                pass
            if len(key) in (16, 24) and len(ct) % 8 == 0:
                try:
                    pt_candidates.append(("3DES-ECB", DES3.new(key, DES3.MODE_ECB).decrypt(ct)))
                except ValueError:
                    pass
            try:
                pt_candidates.append(("RC4", ARC4.new(key).decrypt(ct)))
            except ValueError:
                pass

            for mode_name, raw_pt in pt_candidates:
                variants = [raw_pt]
                try:
                    variants.insert(0, unpad(raw_pt, 16))
                except ValueError:
                    pass
                for pt in variants:
                    if not pt:
                        continue
                    txt = pt.decode("utf-8", errors="ignore")
                    flags = matcher.find_flags(txt)
                    ratio = sum(1 for c in pt if 32 <= c <= 126 or c in (9, 10, 13)) / len(pt)
                    if flags or ratio >= 0.90:
                        findings.append(
                            Finding(
                                plugin="crypto",
                                title=f"Decrypted symmetric ciphertext via {mode_name} (PyCryptodome)",
                                detail=f"[{source}] {txt[:180]!r}",
                                confidence="high" if flags else "medium",
                                flag_candidate=flags[0] if flags else None,
                                data={"mode": mode_name},
                            )
                        )
                        return findings
    return findings


def _trigram_score(s: str, *, keep_spaces: bool = True) -> float:
    low = "".join(ch for ch in s.lower() if "a" <= ch <= "z" or (keep_spaces and ch == " "))
    score = 0.0
    for tg, w in (("the", 5.0), ("and", 4.0), ("ing", 3.5), ("her", 2.5), ("ere", 2.5), ("for", 2.5), ("ion", 2.5), ("flag", 8.0)):
        if tg in low:
            score += w * low.count(tg)
    return score / max(1.0, len(low) / 10.0)


def _extract_split_known_flags(decoded_text: str, matcher: FlagMatcher) -> list[str]:
    """Find flag matches, splitting space-stripped words concatenated before a known prefix."""
    from ctf_tool.core.flag import KNOWN_CTF_PREFIXES

    out: list[str] = []
    for cand in matcher.find_flags(decoded_text):
        pfx, rest = cand.split("{", 1)
        p_low = pfx.lower()
        split_hit = None
        if p_low not in KNOWN_CTF_PREFIXES:
            for k_pfx in KNOWN_CTF_PREFIXES:
                if len(k_pfx) >= 3 and p_low.endswith(k_pfx):
                    idx = p_low.rfind(k_pfx)
                    split_hit = f"{pfx[idx:]}{{{rest}"
                    break
        if split_hit and split_hit not in out:
            out.append(split_hit)
        elif cand not in out:
            out.append(cand)
    return out


_SUB_BIGRAM_WEIGHTS: dict[str, float] = {
    "th": 4.2, "he": 4.0, "in": 3.2, "er": 3.0, "an": 2.9, "re": 2.7, "on": 2.5,
    "at": 2.3, "en": 2.3, "nd": 2.2, "ti": 2.2, "es": 2.2, "or": 2.1, "te": 2.1,
    "of": 2.0, "ed": 2.0, "is": 2.1, "it": 2.0, "al": 1.9, "ar": 1.9, "st": 2.0,
    "to": 2.0, "nt": 1.9, "ng": 1.9, "se": 1.8, "ha": 1.8, "as": 1.8, "ou": 1.8,
    "io": 1.7, "le": 1.7, "ve": 1.6, "co": 1.7, "me": 1.6, "de": 1.6, "hi": 1.6,
    "ri": 1.5, "ro": 1.5, "ic": 1.5, "ne": 1.5, "ea": 1.6, "ra": 1.5, "ce": 1.5,
    "li": 1.5, "ch": 1.6, "ll": 1.5, "be": 1.4, "ma": 1.4, "si": 1.4, "om": 1.4,
    "ur": 1.4, "ca": 1.5, "el": 1.4, "ta": 1.5, "la": 1.4, "ns": 1.4, "di": 1.4,
    "fo": 1.4, "ho": 1.4, "pe": 1.4, "ec": 1.4, "pr": 1.4, "no": 1.4, "ct": 1.3,
    "us": 1.4, "ac": 1.4, "ot": 1.3, "il": 1.3, "tr": 1.4, "ly": 1.5, "nc": 1.3,
    "et": 1.3, "ut": 1.3, "ss": 1.3, "so": 1.3, "rs": 1.3, "un": 1.3, "lo": 1.3,
    "wa": 1.3, "ge": 1.3, "ie": 1.3, "ow": 1.3, "wi": 1.3, "ee": 1.3, "ai": 1.2,
    "qu": 2.0, "ck": 1.5, "sh": 1.3, "ph": 1.2, "wh": 1.3, "ke": 1.2, "pl": 1.2,
    " t": 4.0, " a": 3.5, " s": 2.8, " i": 2.5, " o": 2.5, " c": 2.6, " w": 2.4,
    " p": 2.4, " f": 2.3, " b": 2.3, " m": 2.2, " d": 2.0, " h": 2.0, " r": 1.8,
    " l": 1.8, " n": 1.5, " g": 1.5, " u": 1.4, "e ": 4.2, "s ": 3.5, "d ": 3.0,
    "n ": 2.8, "t ": 2.8, "r ": 2.5, "y ": 2.4, "l ": 1.8, "g ": 1.8, "f ": 1.4,
}
_SUB_BAD_BIGRAMS: frozenset[str] = frozenset({
    "jq", "qj", "qx", "xq", "qz", "zq", "jx", "xj", "jz", "zj", "zx", "xz",
    "qk", "kq", "vq", "qv", "wx", "xw", "bk", "wq", "qw", "pz", "zp", "bx",
    "fq", "qf", "vz", "zv", "hx", "xh", "px", "xp", "vb", "bv", "fv", "vf",
    "wv", "vw", "jv", "vj", "kz", "zk", "j ", "q ", "z ", " x", " q",
})


def _word_pattern(w: str) -> tuple[int, ...]:
    seen: dict[str, int] = {}
    out: list[int] = []
    for ch in w:
        if ch not in seen:
            seen[ch] = len(seen)
        out.append(seen[ch])
    return tuple(out)


def solve_substitution_cipher(
    text: str,
    matcher: FlagMatcher,
    source: str = "inline",
    extra_corpus: str | None = None,
    flag_prefix: str | None = None,
) -> list[Finding]:
    """Deterministic key-header, cross-corpus O(676) bigram 2-opt, and crib-pinned monoalphabetic substitution solver."""
    alpha_full = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

    def apply_map_str(txt: str, mp: dict[str, str]) -> str:
        out: list[str] = []
        for ch in txt:
            u = ch.upper()
            if u in mp:
                p = mp[u]
                out.append(p.lower() if ch.islower() else p)
            else:
                out.append(ch)
        return "".join(out)

    # 0. Explicit 26-letter substitution alphabet key on first non-empty line
    non_empty_lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if non_empty_lines:
        first_tok = non_empty_lines[0].upper()
        if len(first_tok) == 26 and first_tok.isalpha() and len(set(first_tok)) == 26:
            map_fwd = {first_tok[i]: alpha_full[i] for i in range(26)}
            map_inv = {alpha_full[i]: first_tok[i] for i in range(26)}
            body = "\n".join(non_empty_lines[1:]) or text
            for direction, mp in (("key->alpha", map_fwd), ("alpha->key", map_inv)):
                dec_body = apply_map_str(body[:12_000], mp)
                flags = _extract_split_known_flags(dec_body, matcher)
                if flags or _trigram_score(dec_body[:2000]) >= 5.5:
                    return [
                        Finding(
                            plugin="crypto",
                            title=f"Monoalphabetic substitution decoded via explicit 26-char key ({direction})",
                            detail=f"[{source}] {dec_body[:180]!r}",
                            confidence="high" if flags else "medium",
                            flag_candidate=flags[0] if flags else None,
                            data={"key_line": first_tok, "direction": direction},
                        )
                    ]

    # Normalize corpus (up to 1 MB) into 27x27 bigram counts for O(676) 2-opt swaps
    use_corpus = extra_corpus if (extra_corpus and len(extra_corpus) > max(len(text) * 2, 200)) else None
    train_raw = use_corpus if use_corpus else text
    norm: list[int] = []
    prev_sp = True
    for ch in train_raw[:1_000_000]:
        cl = ch.lower()
        if "a" <= cl <= "z":
            norm.append(ord(cl) - 97)
            prev_sp = False
        elif ch in (" ", "\n", "\r", "\t", "_", "-", ",", "."):
            if not prev_sp:
                norm.append(26)
                prev_sp = True
    alpha_count = sum(1 for v in norm if v < 26)
    if alpha_count < 80 and not use_corpus:
        return []
    sample_check = text[:2000]
    if any(tok in sample_check for tok in ("def ", "import ", "function ", "-----BEGIN ", "#include", "<html>")):
        return []
    sample_lines = [ln.strip() for ln in text[:8000].splitlines() if ln.strip()]
    if len(sample_lines) >= 10 and " " not in "\n".join(sample_lines[:10]):
        digit_lines = sum(1 for ln in sample_lines[:50] if any(c.isdigit() for c in ln))
        if digit_lines >= min(len(sample_lines), 50) * 0.3:
            return []
    has_spaces = 26 in norm
    if not use_corpus and _trigram_score(sample_check, keep_spaces=has_spaces) >= (7.5 if has_spaces else 15.0):
        return []

    bg = [[0] * 27 for _ in range(27)]
    unig = [0] * 26
    for a, b in zip(norm, norm[1:]):
        if a < 26:
            unig[a] += 1
        bg[a][b] += 1
    if norm and norm[-1] < 26:
        unig[norm[-1]] += 1
    total_bg = max(1, sum(sum(r) for r in bg))

    W = [[0.0] * 27 for _ in range(27)]
    for i in range(27):
        ci = " " if i == 26 else chr(97 + i)
        for j in range(27):
            cj = " " if j == 26 else chr(97 + j)
            pair = ci + cj
            if pair in _SUB_BIGRAM_WEIGHTS:
                W[i][j] = _SUB_BIGRAM_WEIGHTS[pair]
            elif pair in _SUB_BAD_BIGRAMS:
                W[i][j] = -3.5

    nz = [(i, j, bg[i][j]) for i in range(27) for j in range(27) if bg[i][j] > 0]
    en_freq = "ETAOINSHRDLCUMWFGYPBVKJXQZ"
    c_order = sorted(range(26), key=lambda c: (-unig[c], c))
    seed_perm = [0] * 27
    seed_perm[26] = 26
    for idx, c in enumerate(c_order):
        seed_perm[c] = ord(en_freq[idx]) - 65

    # Pattern crib-locking when target text contains `<cipher_prefix>{...}`
    locked: set[int] = set()
    crib_locked_label = ""
    if "{" in text:
        before_b = text.split("{", 1)[0][-16:].lower()
        alpha_before = "".join(ch for ch in before_b if "a" <= ch <= "z")
        crib_cands = ("academy", "picoctf", "flag")
        if flag_prefix and flag_prefix.isalpha():
            crib_cands = (flag_prefix.lower(), *crib_cands)
        for cand_pfx in crib_cands:
            if len(alpha_before) >= len(cand_pfx):
                slice_c = alpha_before[-len(cand_pfx) :]
                if _word_pattern(slice_c) == _word_pattern(cand_pfx):
                    for ch_c, ch_p in zip(slice_c, cand_pfx):
                        c_idx = ord(ch_c) - 97
                        p_idx = ord(ch_p) - 97
                        cur_p = seed_perm[c_idx]
                        for other in range(26):
                            if seed_perm[other] == p_idx:
                                seed_perm[other] = cur_p
                                seed_perm[c_idx] = p_idx
                                break
                        locked.add(c_idx)
                    crib_locked_label = f" (crib={cand_pfx})"
                    break

    def eval_perm(perm: list[int]) -> float:
        return sum(cnt * W[perm[a]][perm[b]] for a, b, cnt in nz) * (100.0 / total_bg)

    best_sc = -1e9
    best_perm = list(seed_perm)
    free_vars = [c for c in c_order if c not in locked]
    rng = random.Random(1337)
    for restart in range(4):
        perm = list(seed_perm)
        if restart > 0 and len(free_vars) >= 4:
            for _ in range(8):
                a, b = rng.sample(free_vars[: min(18, len(free_vars))], 2)
                perm[a], perm[b] = perm[b], perm[a]
        cur_sc = eval_perm(perm)
        for _ in range(5):
            improved = False
            for i in range(len(free_vars)):
                for j in range(i + 1, len(free_vars)):
                    a, b = free_vars[i], free_vars[j]
                    perm[a], perm[b] = perm[b], perm[a]
                    sc = eval_perm(perm)
                    if sc > cur_sc + 1e-9:
                        cur_sc = sc
                        improved = True
                    else:
                        perm[a], perm[b] = perm[b], perm[a]
            if not improved:
                break
        if cur_sc > best_sc:
            best_sc = cur_sc
            best_perm = perm

    final_map = {chr(65 + i): chr(65 + best_perm[i]) for i in range(26)}
    decoded_target = apply_map_str(text[:16_000], final_map)
    flags = _extract_split_known_flags(decoded_target, matcher)
    if not flags and use_corpus and len(text.strip()) <= 96 and best_sc >= 100.0:
        clean_inner = decoded_target.strip()
        if re.fullmatch(r"[A-Za-z0-9_]{6,80}", clean_inner):
            pfx = flag_prefix or matcher.prefix or "academy"
            flags = matcher.find_flags(f"{pfx}{{{clean_inner}}}")
    if flags or best_sc >= 100.0:
        return [
            Finding(
                plugin="crypto",
                title=f"Monoalphabetic substitution 2-opt decode{crib_locked_label}",
                detail=f"[{source}] score={best_sc:.1f} sample={decoded_target[:160]!r}",
                confidence="high" if flags else "medium",
                flag_candidate=flags[0] if flags else None,
            )
        ]
    return []


def solve_python_cipher_z3(
    source_text: str,
    ciphertext_text: str,
    matcher: FlagMatcher,
    source: str = "inline",
) -> list[Finding]:
    """Use Z3 BitVec symbolic inversion when a Python script encodes flag bytes with simple arithmetic/bitwise maps."""
    if importlib.util.find_spec("z3") is None:
        return []
    if len(source_text) > 16_000 or ("ord(" not in source_text and "chr(" not in source_text):
        return []
    # Match single-byte loop patterns: out.append((ord(c) ^ K) + M) / [(b ^ i) for i, b in enumerate(flag)]
    comp_re = re.search(
        r"\[\s*([^\]]{4,80}?)\s+for\s+(?:(\w+)\s*,\s*)?(\w+)\s+in\s+(?:enumerate\()?\s*\w+\)?\s*\]",
        source_text,
    )
    arr_match = re.search(r"\[(\s*\d+(?:\s*,\s*\d+){5,127}\s*)\]", ciphertext_text)
    if not comp_re or not arr_match:
        return []
    expr_str = comp_re.group(1).strip()
    idx_var = comp_re.group(2)
    ch_var = comp_re.group(3)
    target = [int(x.strip()) for x in arr_match.group(1).split(",")]
    if not (6 <= len(target) <= 96):
        return []

    code = (
        "import json, z3\n"
        f"expr_src = {expr_str!r}\n"
        f"idx_var = {idx_var!r}\n"
        f"ch_var = {ch_var!r}\n"
        f"target = {target!r}\n"
        "s = z3.Solver()\n"
        "bs = [z3.BitVec(f'b_{k}', 16) for k in range(len(target))]\n"
        "for b in bs:\n"
        "    s.add(b >= 32, b <= 126)\n"
        "for i, t in enumerate(target):\n"
        "    env = {ch_var: bs[i], 'ord': lambda x: x, 'int': lambda x: x}\n"
        "    if idx_var:\n"
        "        env[idx_var] = i\n"
        "    val = eval(expr_src, {'__builtins__': {}}, env)\n"
        "    s.add((val & 0xFFFF) == (t & 0xFFFF))\n"
        "if s.check() == z3.sat:\n"
        "    m = s.model()\n"
        "    print(json.dumps(''.join(chr(m[b].as_long()) for b in bs)))\n"
    )
    rc, out, _ = run_python_solver_isolated(code, timeout_s=5.0)
    if rc == 0 and out.strip():
        import json as _json

        cand = _json.loads(out.strip())
        flags = matcher.find_flags(cand)
        return [
            Finding(
                plugin="crypto",
                title="Symbolic Python cipher inverted via Z3 BitVec solver",
                detail=f"[{source}] {cand}",
                confidence="high" if flags else "medium",
                flag_candidate=flags[0] if flags else None,
            )
        ]
    return []


def sympy_solve_integer_roots(coeffs_low_to_high: list[int]) -> list[int]:
    """Optional SymPy integer root solver with in-process ZZ factorization and pure-Python fallback."""
    if not coeffs_low_to_high:
        return []
    if importlib.util.find_spec("sympy") is not None:
        try:
            import sympy as sp

            x = sp.Symbol("x")
            rev_coeffs = [int(c) for c in reversed(coeffs_low_to_high)]
            while len(rev_coeffs) > 1 and rev_coeffs[0] == 0:
                rev_coeffs.pop(0)
            if len(rev_coeffs) >= 2:
                poly = sp.Poly.from_list(rev_coeffs, x, domain=sp.ZZ)
                roots: list[int] = []
                _, fac_list = poly.factor_list()
                for fac, _ in fac_list:
                    if fac.degree() == 1:
                        a1, a0 = int(fac.LC()), int(fac.TC())
                        if a1 != 0 and (-a0) % a1 == 0:
                            roots.append((-a0) // a1)
                return sorted(set(roots))
        except Exception:
            pass
    # Pure-Python rational-root test on constant term divisors
    c0 = abs(coeffs_low_to_high[0])
    if c0 == 0:
        return [0]
    found: list[int] = []
    if c0 <= 1_000_000:
        for cand in range(1, min(c0 + 1, 10_001)):
            if c0 % cand == 0:
                for sign in (cand, -cand):
                    if sum(c * (sign ** i) for i, c in enumerate(coeffs_low_to_high)) == 0:
                        found.append(sign)
    return sorted(set(found))


def parse_asn1_der_tlvs(der: bytes, offset: int = 0, limit: int | None = None) -> list[tuple[int, bytes, Any]]:
    """Minimal recursive ASN.1 DER parser returning (tag, raw_value, children_or_None)."""
    end = len(der) if limit is None else min(len(der), limit)
    nodes: list[tuple[int, bytes, Any]] = []
    pos = offset
    while pos + 2 <= end:
        tag = der[pos]
        lb = der[pos + 1]
        pos += 2
        if lb & 0x80:
            nlen = lb & 0x7F
            if nlen == 0 or pos + nlen > end:
                break
            val_len = int.from_bytes(der[pos : pos + nlen], "big")
            pos += nlen
        else:
            val_len = lb
        if pos + val_len > end or val_len < 0:
            break
        val = der[pos : pos + val_len]
        pos += val_len
        children: Any = None
        if tag in (0x30, 0x31) or (tag & 0xE0 == 0xA0):
            children = parse_asn1_der_tlvs(val, 0, len(val))
        elif tag == 0x03 and len(val) >= 3 and val[0] == 0 and val[1] in (0x30, 0x02):
            children = parse_asn1_der_tlvs(val, 1, len(val))
        elif tag == 0x04 and len(val) >= 2 and val[0] == 0x30:
            children = parse_asn1_der_tlvs(val, 0, len(val))
        nodes.append((tag, val, children))
    return nodes


def extract_pem_rsa_pubkeys_der(text: str) -> list[tuple[int, int]]:
    """Extract (n, e) pairs cleanly from X.509 CERTIFICATE / PUBLIC KEY / RSA PRIVATE KEY PEMs via DER."""
    import base64 as _b64
    import binascii as _ba

    pem_re = re.compile(
        r"-----BEGIN (?:(?:RSA )?(?:PUBLIC|PRIVATE) KEY|CERTIFICATE)-----(.*?)-----END (?:(?:RSA )?(?:PUBLIC|PRIVATE) KEY|CERTIFICATE)-----",
        re.DOTALL,
    )
    keys: list[tuple[int, int]] = []

    def _walk(nodes: list[tuple[int, bytes, Any]]) -> None:
        ints = [int.from_bytes(v, "big") for t, v, _ in nodes if t == 0x02 and v]
        if len(ints) >= 2 and ints[0].bit_length() >= 32 and ints[1] in (3, 5, 17, 257, 65537):
            pair = (ints[0], ints[1])
            if pair not in keys:
                keys.append(pair)
        elif len(ints) >= 3 and ints[0] in (0, 1) and ints[1].bit_length() >= 32 and 2 <= ints[2] <= 0x1000001:
            pair = (ints[1], ints[2])
            if pair not in keys:
                keys.append(pair)
        for _, _, ch in nodes:
            if ch:
                _walk(ch)

    for m in pem_re.finditer(text):
        b64 = re.sub(r"\s+", "", m.group(1))
        try:
            der = _b64.b64decode(b64)
        except (_ba.Error, ValueError):
            continue
        _walk(parse_asn1_der_tlvs(der))
    return keys


def extract_csr_and_cert_flags(text: str, matcher: FlagMatcher, source: str = "inline") -> list[Finding]:
    """Decode PEM Certificate Signing Requests (CSR) and Certificates for Subject/extension strings."""
    import base64 as _b64
    import binascii as _ba

    csr_re = re.compile(
        r"-----BEGIN (?:NEW )?(?:CERTIFICATE REQUEST|CERTIFICATE)-----(.*?)-----END (?:NEW )?(?:CERTIFICATE REQUEST|CERTIFICATE)-----",
        re.DOTALL,
    )
    findings: list[Finding] = []
    for m in csr_re.finditer(text):
        b64 = re.sub(r"\s+", "", m.group(1))
        try:
            der = _b64.b64decode(b64)
        except (_ba.Error, ValueError):
            continue
        strings = [s.decode("ascii", errors="ignore") for s in re.findall(rb"[\x20-\x7e]{6,256}", der)]
        joined = " | ".join(strings)
        flags = matcher.find_flags(joined) or FlagMatcher().find_flags(joined)
        if flags:
            findings.append(
                Finding(
                    plugin="crypto",
                    title="PEM Certificate/CSR ASN.1 string recovered",
                    detail=f"[{source}] {flags[0]}",
                    confidence="high",
                    flag_candidate=flags[0],
                )
            )
    return findings


def franklin_reiter_attack(n: int, e: int, c1: int, c2: int, delta: int) -> int | None:
    """Franklin-Reiter Related Message Attack via monic polynomial GCD in Z_n[x]: m1 = m2 + delta."""
    if n <= 3 or e < 2 or e > 257:
        return None

    def _trim(p: list[int]) -> list[int]:
        out = [c % n for c in p]
        while out and out[-1] == 0:
            out.pop()
        return out

    def _poly_mul(a: list[int], b: list[int]) -> list[int]:
        res = [0] * (len(a) + len(b) - 1)
        for i, x in enumerate(a):
            for j, y in enumerate(b):
                res[i + j] = (res[i + j] + x * y) % n
        return _trim(res)

    def _poly_pow(p: list[int], exp: int) -> list[int]:
        res = [1]
        base = p
        k = exp
        while k > 0:
            if k & 1:
                res = _poly_mul(res, base)
            base = _poly_mul(base, base)
            k >>= 1
        return res

    def _poly_mod(a: list[int], b: list[int]) -> list[int]:
        r = list(a)
        b = _trim(b)
        if not b:
            return r
        inv_lb = pow(b[-1], -1, n)
        db = len(b) - 1
        while len(r) - 1 >= db:
            shift = len(r) - 1 - db
            coef = (r[-1] * inv_lb) % n
            for i in range(db + 1):
                r[shift + i] = (r[shift + i] - coef * b[i]) % n
            r = _trim(r)
        return r

    # f1(x) = (x + delta)^e - c1, f2(x) = x^e - c2
    try:
        f1 = _poly_pow([delta % n, 1], e)
        f1[0] = (f1[0] - (c1 % n)) % n
        f1 = _trim(f1)
        f2 = [(-c2) % n] + [0] * (e - 1) + [1]
        f2 = _trim(f2)
        a, b = f1, f2
        while b:
            a, b = b, _poly_mod(a, b)
        if len(a) == 2 and a[1] != 0:
            m2 = (-a[0] * pow(a[1], -1, n)) % n
            if pow(m2, e, n) == c2 % n:
                return m2
    except ValueError:
        return None
    return None


def _pohlig_hellman_prime(g: int, h: int, p: int, smooth_limit: int = 200_000) -> tuple[int, int] | None:
    """Solve g^x ≡ h (mod prime p) when p - 1 is B-smooth via exact-order Pohlig-Hellman + BSGS."""
    import sympy as sp

    try:
        facs_p = sp.factorint(p - 1, limit=smooth_limit, use_rho=False, use_pm1=False)
    except Exception:
        return None
    if any(q > smooth_limit for q in facs_p):
        return None

    # Compute exact multiplicative order of g mod p by dividing smooth prime factors
    ord_g = p - 1
    for q_raw, exp_raw in facs_p.items():
        q = int(q_raw)
        for _ in range(int(exp_raw)):
            if pow(g, ord_g // q, p) == 1:
                ord_g //= q
            else:
                break

    facs: dict[int, int] = {}
    tmp = ord_g
    for q_raw in facs_p:
        q = int(q_raw)
        cnt = 0
        while tmp % q == 0:
            cnt += 1
            tmp //= q
        if cnt:
            facs[q] = cnt
    order = ord_g

    def _bsgs_mod(base: int, target: int, bound: int) -> int | None:
        m = math.isqrt(bound) + 1
        tbl: dict[int, int] = {}
        cur = 1
        for j in range(m):
            tbl.setdefault(cur, j)
            cur = (cur * base) % p
        inv_bm = pow(base, -m, p)
        gamma = target % p
        for i in range(m + 1):
            if gamma in tbl:
                ans = i * m + tbl[gamma]
                if pow(base, ans, p) == target % p:
                    return ans
            gamma = (gamma * inv_bm) % p
        return None

    congs: list[tuple[int, int]] = []
    for q, exp in facs.items():
        qe = q ** exp
        g_sub = pow(g, order // qe, p)
        h_sub = pow(h, order // qe, p)
        g_base = pow(g_sub, q ** (exp - 1), p)
        xk = 0
        for idx in range(exp):
            inv_gx = pow(g_sub, -xk, p) if xk else 1
            diff = (h_sub * inv_gx) % p
            hi = pow(diff, q ** (exp - 1 - idx), p)
            di = _bsgs_mod(g_base, hi, q)
            if di is None:
                return None
            xk += di * (q ** idx)
        congs.append((xk, qe))

    x_ans = 0
    for rem, mod_i in congs:
        m_rest = order // mod_i
        x_ans = (x_ans + rem * m_rest * pow(m_rest, -1, mod_i)) % order
    return (x_ans, order) if pow(g, x_ans, p) == h % p else None


def solve_smooth_composite_dlp(g: int, c: int, primes: list[int]) -> int | None:
    """Solve g^m ≡ c (mod prod(primes)) using Pohlig-Hellman mod each p_i and generalized CRT."""
    if not primes or g <= 1:
        return None
    congs: list[tuple[int, int]] = []
    for p in primes:
        res = _pohlig_hellman_prime(g % p, c % p, p)
        if res is None:
            return None
        congs.append(res)
    # Non-coprime CRT across moduli (order_i = p_i - 1)
    x_cur, mod_cur = congs[0]
    for rem, mod_i in congs[1:]:
        g_div = math.gcd(mod_cur, mod_i)
        if (rem - x_cur) % g_div != 0:
            return None
        step = mod_i // g_div
        k = (((rem - x_cur) // g_div) * pow(mod_cur // g_div, -1, step)) % step
        x_cur += mod_cur * k
        mod_cur *= step
        x_cur %= mod_cur
    return x_cur


def run_sage_script_isolated(script_path: Path, timeout_s: float = 10.0) -> tuple[bool, str]:
    """Invoke external `sage` CLI safely if installed on the system."""
    sage_bin = shutil.which("sage")
    if not sage_bin or not script_path.is_file():
        return False, "sage binary not installed"
    proc = subprocess.run(
        [sage_bin, str(script_path)],
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return proc.returncode == 0, proc.stdout[:65_536]


# ---------------------------------------------------------------------------
# 6. Cross-File RSA Private-Key PEM/DER Decryption (OAEP / PKCS1v1.5 / Raw)
# ---------------------------------------------------------------------------

_PEM_PRIV_RE = re.compile(
    r"-----BEGIN (?:RSA )?PRIVATE KEY-----.*?-----END (?:RSA )?PRIVATE KEY-----",
    re.DOTALL,
)


def solve_rsa_private_key_decrypt(
    text_blobs: list[tuple[str, str]],
    binary_blobs: list[tuple[str, bytes]],
    matcher: FlagMatcher,
    allow_network: bool = False,
) -> list[Finding]:
    """Recover RSA private keys from PEM blocks (incl. corrupted DER keys via FactorDB) and decrypt ciphertexts."""
    if importlib.util.find_spec("Crypto") is None or not binary_blobs:
        return []

    from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5
    from Crypto.Hash import SHA256
    from Crypto.PublicKey import RSA

    keys: list[tuple[str, Any]] = []
    seen_mods: set[int] = set()
    for src_name, blob in text_blobs:
        for m in _PEM_PRIV_RE.finditer(blob):
            pem_txt = m.group(0).replace("\r\n", "\n")
            try:
                key_obj = RSA.import_key(pem_txt)
                if getattr(key_obj, "d", None) and int(key_obj.n) not in seen_mods:
                    seen_mods.add(int(key_obj.n))
                    keys.append((src_name, key_obj))
                    continue
            except Exception:
                pass
            # Corrupted DER RSAPrivateKey recovery (zeroed d/q/dp) via FactorDB if allow_network
            for n_cand, e_cand in extract_pem_rsa_pubkeys_der(pem_txt):
                if n_cand in seen_mods or not allow_network:
                    continue
                try:
                    import json as _js
                    import urllib.request as _ur

                    req = _ur.Request(f"https://factordb.com/api?query={n_cand}", headers={"User-Agent": "ctf-tool"})
                    with _ur.urlopen(req, timeout=6) as resp:  # noqa: S310
                        data = _js.loads(resp.read().decode("utf-8", errors="replace"))
                    if data.get("status") == "FF" and len(data.get("factors", [])) == 2:
                        p_v = int(data["factors"][0][0])
                        q_v = int(data["factors"][1][0])
                        if p_v * q_v == n_cand:
                            phi_v = (p_v - 1) * (q_v - 1)
                            d_v = pow(e_cand, -1, phi_v)
                            seen_mods.add(n_cand)
                            keys.append((f"{src_name}:factordb", RSA.construct((n_cand, e_cand, d_v, p_v, q_v))))
                except Exception:
                    pass

    if not keys:
        return []

    findings: list[Finding] = []
    for key_src, key_obj in keys:
        key_bytes_len = max(1, (key_obj.n.bit_length() + 7) // 8)
        for ct_name, ct_raw in binary_blobs:
            if not (16 <= len(ct_raw) <= 4096):
                continue
            # Also handle hex/base64 wrapped ciphertext if raw len != key modulus len
            ct_variants: list[tuple[str, bytes]] = [("raw", ct_raw)]
            if len(ct_raw) != key_bytes_len:
                stripped = ct_raw.strip()
                if len(stripped) % 2 == 0 and re.fullmatch(rb"[0-9a-fA-F]+", stripped):
                    try:
                        ct_variants.append(("hex", bytes.fromhex(stripped.decode("ascii"))))
                    except ValueError:
                        pass

            for ct_enc_lbl, ct in ct_variants:
                if len(ct) > key_bytes_len + 16:
                    continue
                attempts: list[tuple[str, bytes]] = []
                for scheme, fn in (
                    ("RSA-OAEP-SHA1", lambda c_in, k=key_obj: PKCS1_OAEP.new(k).decrypt(c_in)),
                    ("RSA-OAEP-SHA256", lambda c_in, k=key_obj: PKCS1_OAEP.new(k, hashAlgo=SHA256).decrypt(c_in)),
                    ("RSA-PKCS1v1.5", lambda c_in, k=key_obj: PKCS1_v1_5.new(k).decrypt(c_in, b"")),
                ):
                    try:
                        pt = fn(ct)
                        if pt:
                            attempts.append((scheme, pt))
                    except (ValueError, TypeError):
                        pass

                # Raw textbook RSA modular exponentiation fallback
                c_int = int.from_bytes(ct, "big")
                if 1 < c_int < key_obj.n:
                    m_int = pow(c_int, key_obj.d, key_obj.n)
                    raw_m = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big")
                    attempts.append(("RSA-raw-modexp", raw_m))
                    # Extract PKCS#1 v1.5 / unpadded tail after 0x00 separator if present
                    if b"\x00" in raw_m:
                        attempts.append(("RSA-padded-tail", raw_m.rsplit(b"\x00", 1)[-1]))

                for scheme, pt in attempts:
                    txt = pt.decode("utf-8", errors="ignore").strip("\x00\r\n ")
                    if not txt:
                        continue
                    flags = matcher.find_flags(txt) or FlagMatcher().find_flags(txt)
                    ratio = sum(1 for ch in txt if 32 <= ord(ch) <= 126) / len(txt)
                    if flags or ratio >= 0.90:
                        findings.append(
                            Finding(
                                plugin="crypto",
                                title=f"RSA private key decryption succeeded ({scheme})",
                                detail=f"key from [{key_src}] decrypted [{ct_name}] ({ct_enc_lbl}): {txt[:180]}",
                                confidence="high",
                                flag_candidate=flags[0] if flags else None,
                                data={"scheme": scheme, "key_source": key_src, "ciphertext": ct_name},
                            )
                        )
                        return findings
    return findings


# ---------------------------------------------------------------------------
# 7. Diffie-Hellman / ElGamal Shared-Secret Recovery & Decryption
# ---------------------------------------------------------------------------

def solve_diffie_hellman_text(
    text: str,
    matcher: FlagMatcher,
    source: str = "inline",
) -> list[Finding]:
    """Recover Diffie-Hellman shared secrets (leaked a/b or small-p DLP) and decrypt enc/ct payloads."""
    int_vars: dict[str, int] = {}
    for m in re.finditer(r"(?<![A-Za-z0-9_])(p|g|A|B|a|b|shared|secret)\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)", text):
        k = m.group(1)
        val = int(m.group(2), 16) if m.group(2).lower().startswith("0x") else int(m.group(2))
        int_vars.setdefault(k, val)

    if "p" not in int_vars or int_vars["p"] <= 3:
        return []
    p = int_vars["p"]
    g = int_vars.get("g", 2)

    shared_cands: list[tuple[str, int]] = []
    if "shared" in int_vars:
        shared_cands.append(("given shared secret", int_vars["shared"]))
    if "secret" in int_vars:
        shared_cands.append(("given secret", int_vars["secret"]))
    if "A" in int_vars and "b" in int_vars:
        shared_cands.append(("pow(A, b, p)", pow(int_vars["A"], int_vars["b"], p)))
    if "B" in int_vars and "a" in int_vars:
        shared_cands.append(("pow(B, a, p)", pow(int_vars["B"], int_vars["a"], p)))
    if not shared_cands and "A" in int_vars and "B" in int_vars and p.bit_length() <= 48 and importlib.util.find_spec("sympy") is not None:
        try:
            import sympy as sp

            priv_a = int(sp.discrete_log(p, int_vars["A"] % p, g % p))
            shared_cands.append(("SymPy discrete_log(A, g, p)", pow(int_vars["B"], priv_a, p)))
        except Exception:
            pass

    if not shared_cands:
        return []

    ct_blobs: list[bytes] = []
    for m_ct in re.finditer(r"\b(?:enc|ct|ciphertext|cipher|encrypted|flag_enc)\b\s*[:=]\s*['\"]?([0-9a-fA-F]{12,4096})['\"]?", text, re.I):
        hx = m_ct.group(1)
        if len(hx) % 2 == 0:
            ct_blobs.append(bytes.fromhex(hx))
    if not ct_blobs:
        return []

    import hashlib as _hl

    findings: list[Finding] = []
    has_crypto = importlib.util.find_spec("Crypto") is not None
    for how, s_val in shared_cands:
        s_bytes = s_val.to_bytes(max(1, (s_val.bit_length() + 7) // 8), "big")
        s_hash_bytes = _hl.sha256(s_bytes).digest()
        s_hash_str = _hl.sha256(str(s_val).encode("ascii")).digest()
        xor_keys = [
            ("shared % 256", bytes([s_val % 256])),
            ("shared bytes", s_bytes),
            ("sha256(shared_bytes)", s_hash_bytes),
            ("sha256(str(shared))", s_hash_str),
        ]
        for ct in ct_blobs:
            pts: list[tuple[str, bytes]] = [
                (k_lbl, bytes(ct[i] ^ kb[i % len(kb)] for i in range(len(ct))))
                for k_lbl, kb in xor_keys
            ]
            if has_crypto and len(ct) % 16 == 0:
                from Crypto.Cipher import AES
                from Crypto.Util.Padding import unpad

                for k_lbl, kb in (("sha256(bytes)[:16]", s_hash_bytes[:16]), ("sha256(str)[:16]", s_hash_str[:16])):
                    try:
                        raw_dec = AES.new(kb, AES.MODE_ECB).decrypt(ct)
                        try:
                            pts.append((f"AES-ECB {k_lbl}", unpad(raw_dec, 16)))
                        except ValueError:
                            pts.append((f"AES-ECB {k_lbl}", raw_dec))
                    except ValueError:
                        pass

            for k_lbl, pt in pts:
                txt = pt.decode("utf-8", errors="ignore")
                flags = matcher.find_flags(txt) or FlagMatcher().find_flags(txt)
                ratio = sum(1 for ch in txt if 32 <= ord(ch) <= 126) / max(1, len(txt))
                if flags or (len(txt) >= 8 and ratio >= 0.95 and "_" in txt):
                    findings.append(
                        Finding(
                            plugin="crypto",
                            title=f"Diffie-Hellman shared secret decrypted ({how}, {k_lbl})",
                            detail=f"[{source}] {txt[:180]}",
                            confidence="high" if flags else "medium",
                            flag_candidate=flags[0] if flags else None,
                            data={"method": how, "key_derivation": k_lbl},
                        )
                    )
                    return findings
    return findings


# ---------------------------------------------------------------------------
# 12. Timestamped AES, Nibble Base16 Ciphers, & Custom Deterministic Python Ciphers
# ---------------------------------------------------------------------------

def solve_timestamped_aes(
    text: str,
    matcher: FlagMatcher,
    source: str = "combined",
) -> list[Finding]:
    """Recover AES-ECB/CBC flags encrypted with keys derived from an approximate Unix timestamp."""
    if importlib.util.find_spec("Crypto") is None:
        return []
    ts_cands: list[int] = []
    for ts_m in re.finditer(r"(?:around|time(?:stamp)?|epoch)\D{0,16}\b(1[5-9]\d{8})\b", text, re.IGNORECASE):
        v = int(ts_m.group(1))
        if v not in ts_cands:
            ts_cands.append(v)
    ct_cands: list[bytes] = []
    for ct_m in re.finditer(r"(?:ciphertext|ct|enc|cipher|encrypted)[^:\r\n]{0,24}[:=]\s*['\"]?([0-9a-fA-F]{32,1024})", text, re.IGNORECASE):
        hx = ct_m.group(1)
        if len(hx) % 32 == 0:
            raw_ct = bytes.fromhex(hx)
            if raw_ct not in ct_cands:
                ct_cands.append(raw_ct)
    if not ts_cands or not ct_cands:
        return []
    ts_hint = ts_cands[0]
    ct = ct_cands[0]

    import hashlib
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad

    low = text.lower()
    use_md5 = "md5" in low and "sha256" not in low
    slice_len = 32 if ("[:32]" in text or "hexdigest" in low) else 16
    if slice_len == 32 and use_md5:
        slice_len = 16
    use_cbc = "mode_cbc" in low

    # Outward spiral from hint timestamp: +-3600s covers timezone/clock skew fast
    max_skew = 7200
    for dist in range(0, max_skew + 1):
        candidates = [ts_hint] if dist == 0 else [ts_hint - dist, ts_hint + dist]
        for ts in candidates:
            s_bytes = str(ts).encode("ascii")
            digest = hashlib.md5(s_bytes).digest() if use_md5 else hashlib.sha256(s_bytes).digest()
            key = digest[:slice_len] if len(digest) >= slice_len else digest
            if len(key) not in (16, 24, 32):
                key = digest[:16]
            try:
                cipher = (
                    AES.new(key, AES.MODE_CBC, iv=b"\x00" * 16)
                    if use_cbc
                    else AES.new(key, AES.MODE_ECB)
                )
                raw = cipher.decrypt(ct)
                pt = unpad(raw, 16)
            except ValueError:
                continue
            try:
                txt = pt.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                continue
            if txt and all(32 <= ord(c) <= 126 or c in "\r\n\t" for c in txt):
                flags = matcher.find_flags(txt) or FlagMatcher().find_flags(txt)
                if flags or ("{" in txt and "}" in txt):
                    return [
                        Finding(
                            plugin="crypto",
                            title=f"Timestamp-derived AES key recovered (ts={ts}, delta={ts - ts_hint:+d}s)",
                            detail=f"[{source}] {txt}",
                            confidence="high" if flags else "medium",
                            flag_candidate=flags[0] if flags else None,
                            data={"timestamp": ts, "delta": ts - ts_hint},
                        )
                    ]
    return []


def solve_nibble_base16_ciphers(
    text: str,
    matcher: FlagMatcher,
    flag_prefix: str | None = None,
    source: str = "combined",
) -> list[Finding]:
    """Break custom nibble base-16 (a..p) Caesar and Vigenere ciphers via charset constraint propagation."""
    low = text.lower()
    if "08b" not in text and "b16_encode" not in low and "[:16]" not in text:
        return []

    tokens = re.findall(r"\b([a-p]{12,128})\b", text)
    cands = [t for t in tokens if len(t) % 2 == 0 and t not in {"abcdefghijklmnop"}]
    if not cands:
        return []

    hex_only = "abcdef0123456789" in text
    allowed = set("abcdef0123456789") if hex_only else set(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-{}!?."
    )
    pfx = flag_prefix or "academy"

    def decode_with_key(enc: str, key_nums: list[int]) -> str | None:
        unshifted = [((ord(ch) - 97) - key_nums[i % len(key_nums)]) % 16 for i, ch in enumerate(enc)]
        chars: list[str] = []
        for i in range(0, len(unshifted), 2):
            val = (unshifted[i] << 4) | unshifted[i + 1]
            ch = chr(val)
            if ch not in allowed:
                return None
            chars.append(ch)
        return "".join(chars)

    for enc in cands[:4]:
        # Key length 1 (New Caesar)
        for k in range(16):
            dec = decode_with_key(enc, [k])
            if dec is not None:
                flags = matcher.find_flags(dec)
                if not flags and len(dec) >= 6:
                    cand_wrap = f"{pfx}{{{dec}}}"
                    flags = matcher.find_flags(cand_wrap)
                return [
                    Finding(
                        plugin="crypto",
                        title=f"Nibble Base16 + Caesar solved (key={chr(97 + k)!r})",
                        detail=f"[{source}] {dec}",
                        confidence="high" if flags else "medium",
                        flag_candidate=flags[0] if flags else None,
                    )
                ]

        # Multi-character key length 2..14 (New Vignere)
        for klen in range(2, min(15, len(enc) // 2 + 1)):
            # Pair positions i = 2*j share key indices (2*j % klen, (2*j+1) % klen)
            # Note: since each nibble pair checks validity of (k_a, k_b) for ascii bytes,
            # propagate domain constraints on k_pos in 0..15.
            domains: list[set[int]] = [set(range(16)) for _ in range(klen)]
            pair_indices = list(range(0, len(enc), 2))
            for idx in pair_indices:
                a_ch = ord(enc[idx]) - 97
                b_ch = ord(enc[idx + 1]) - 97
                pa = idx % klen
                pb = (idx + 1) % klen
                valid_a: set[int] = set()
                valid_b: set[int] = set()
                for ka in domains[pa]:
                    hi = (a_ch - ka) % 16
                    for kb in domains[pb]:
                        lo_nibble = (b_ch - kb) % 16
                        ch = chr((hi << 4) | lo_nibble)
                        if ch in allowed:
                            valid_a.add(ka)
                            valid_b.add(kb)
                domains[pa] &= valid_a
                domains[pb] &= valid_b
                if not domains[pa] or not domains[pb]:
                    break
            else:
                # Backtrack assignment over constrained domains
                prod_size = 1
                for d in domains:
                    prod_size *= len(d)
                if 0 < prod_size <= 250_000:
                    chosen = [0] * klen

                    def bt(pos: int) -> str | None:
                        if pos == klen:
                            return decode_with_key(enc, chosen)
                        for kv in sorted(domains[pos]):
                            chosen[pos] = kv
                            # Quick local check when both slots of any pair <= pos are assigned
                            ok = True
                            for p_idx in pair_indices:
                                pa_i = p_idx % klen
                                pb_i = (p_idx + 1) % klen
                                if pa_i <= pos and pb_i <= pos:
                                    hi = ((ord(enc[p_idx]) - 97) - chosen[pa_i]) % 16
                                    lo_n = ((ord(enc[p_idx + 1]) - 97) - chosen[pb_i]) % 16
                                    if chr((hi << 4) | lo_n) not in allowed:
                                        ok = False
                                        break
                            if ok:
                                res_str = bt(pos + 1)
                                if res_str is not None:
                                    return res_str
                        return None

                    dec = bt(0)
                    if dec is not None:
                        flags = matcher.find_flags(dec)
                        if not flags:
                            cand_wrap = f"{pfx}{{{dec}}}"
                            flags = matcher.find_flags(cand_wrap)
                        key_str = "".join(chr(97 + x) for x in chosen)
                        return [
                            Finding(
                                plugin="crypto",
                                title=f"Nibble Base16 + Vigenere solved (key={key_str!r}, len={klen})",
                                detail=f"[{source}] {dec}",
                                confidence="high" if flags else "medium",
                                flag_candidate=flags[0] if flags else None,
                            )
                        ]
    return []


def solve_custom_python_ciphers(
    text: str,
    matcher: FlagMatcher,
    flag_prefix: str | None = None,
    source: str = "combined",
) -> list[Finding]:
    """Reverse common deterministic custom Python encoders (cyclical lookup / DH-scaled XOR)."""
    pfx = flag_prefix or "academy"

    # 1. DH + scalar multiplier + reverse dynamic XOR (Custom encryption)
    if "dynamic_xor_encrypt" in text and "cipher" in text:
        m_p = re.search(r"\bp\s*=\s*(\d+)", text)
        m_g = re.search(r"\bg\s*=\s*(\d+)", text)
        m_a = re.search(r"\ba\s*=\s*(\d+)", text)
        m_b = re.search(r"\bb\s*=\s*(\d+)", text)
        m_mul = re.search(r"ord\(char\)\s*\*\s*key\s*\*\s*(\d+)", text)
        m_key = re.search(r'test\([^,]+,\s*"([^"]+)"\)', text)
        m_cip = re.search(r"cipher\s*(?:is:|=)\s*\[([0-9,\s]+)\]", text)
        if m_p and m_g and m_a and m_b and m_mul and m_key and m_cip:
            p_v, g_v, a_v, b_v, k_mul = int(m_p.group(1)), int(m_g.group(1)), int(m_a.group(1)), int(m_b.group(1)), int(m_mul.group(1))
            tkey = m_key.group(1)
            arr = [int(x.strip()) for x in m_cip.group(1).split(",") if x.strip()]
            u_v = pow(g_v, a_v, p_v)
            shared_k = pow(u_v, b_v, p_v)
            divisor = shared_k * k_mul
            if divisor > 0 and all(v % divisor == 0 for v in arr):
                semi = [chr(v // divisor) for v in arr]
                dec_rev = "".join(
                    chr(ord(c) ^ ord(tkey[i % len(tkey)]))
                    for i, c in enumerate(semi)
                )[::-1]
                flags = matcher.find_flags(dec_rev) or FlagMatcher().find_flags(dec_rev)
                return [
                    Finding(
                        plugin="crypto",
                        title="Custom DH-scaled dynamic XOR reversed",
                        detail=f"[{source}] {dec_rev}",
                        confidence="high" if flags else "medium",
                        flag_candidate=flags[0] if flags else None,
                    )
                ]

    # 2. Cyclical lookup cipher (C3) + optional #selfinput cube-index extractor
    m_l1 = re.search(r'lookup1\s*=\s*"((?:[^"\\]|\\.)+)"', text)
    m_l2 = re.search(r'lookup2\s*=\s*"((?:[^"\\]|\\.)+)"', text)
    if m_l1 and m_l2 and "(cur - prev)" in text:
        try:
            l1 = m_l1.group(1).encode("ascii").decode("unicode_escape")
            l2 = m_l2.group(1).encode("ascii").decode("unicode_escape")
            mod_n = len(l1)
            if len(l2) == mod_n:
                for tok in re.findall(r"\b([A-Za-z]{40,2048})\b", text):
                    if all(ch in l2 for ch in tok):
                        prev = 0
                        out_chars: list[str] = []
                        for ch in tok:
                            cur = (l2.index(ch) + prev) % mod_n
                            out_chars.append(l1[cur])
                            prev = cur
                        decoded_script = "".join(out_chars)
                        flags = matcher.find_flags(decoded_script)
                        final_out = decoded_script
                        if "#selfinput" in decoded_script and "b * b * b" in decoded_script:
                            # Skip leading newline after last #comment if matching fileinput behavior?
                            # Standard C3 reads exact decoded_script lines concatenated:
                            lines_cat = "".join(decoded_script.splitlines(True))
                            extracted = []
                            b_idx = 1
                            for idx_c, c_ch in enumerate(lines_cat):
                                if idx_c == b_idx * b_idx * b_idx:
                                    extracted.append(c_ch)
                                    b_idx += 1
                            if extracted:
                                final_out = "".join(extracted)
                                cand_wrap = f"{pfx}{{{final_out}}}"
                                flags = matcher.find_flags(cand_wrap)
                        return [
                            Finding(
                                plugin="crypto",
                                title="Cyclical lookup cipher reversed",
                                detail=f"[{source}] {final_out[:180]!r}",
                                confidence="high" if flags else "medium",
                                flag_candidate=flags[0] if flags else None,
                            )
                        ]
        except Exception:
            pass
    return []


# ---------------------------------------------------------------------------
# 13. Float64 Cohen LLL, NTRU, Linear AES, LFSRs, Recurrences, NTT, CPA & Visual
# ---------------------------------------------------------------------------

def lll_float64_cohen(
    basis: list[list[int]],
    delta: float = 0.99,
    max_steps: int = 120_000,
) -> list[list[int]]:
    """Fast Cohen O(n) LLL using native float64 Gram-Schmidt and exact Python int row operations."""
    if not basis:
        return []
    n = len(basis)
    m = len(basis[0])
    B = [list(r) for r in basis]
    ortho = [[0.0] * m for _ in range(n)]
    mu = [[0.0] * n for _ in range(n)]
    nsq = [0.0] * n

    def gs_from(start: int) -> None:
        for i in range(start, n):
            bi = B[i]
            vec = [float(v) for v in bi]
            for j in range(i):
                ns = nsq[j]
                if ns > 1e-12:
                    oj = ortho[j]
                    mij = sum(bi[t] * oj[t] for t in range(m)) / ns
                    mu[i][j] = mij
                    for t in range(m):
                        vec[t] -= mij * oj[t]
            ortho[i] = vec
            nsq[i] = sum(v * v for v in vec)

    gs_from(0)
    k = 1
    steps = 0
    while k < n and steps < max_steps:
        steps += 1
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > 0.5:
                q = round(mu[k][j])
                if q:
                    Bk, Bj = B[k], B[j]
                    for t in range(m):
                        Bk[t] -= q * Bj[t]
                    mk, mj = mu[k], mu[j]
                    qf = float(q)
                    for tj in range(j):
                        mk[tj] -= qf * mj[tj]
                    mk[j] -= qf
        if nsq[k] >= (delta - mu[k][k - 1] ** 2) * nsq[k - 1]:
            k += 1
        else:
            mu_k = mu[k][k - 1]
            B_new = nsq[k] + mu_k * mu_k * nsq[k - 1]
            B[k], B[k - 1] = B[k - 1], B[k]
            if B_new <= 1e-12:
                gs_from(k - 1)
            else:
                t_c = nsq[k - 1] / B_new
                mu_new = mu_k * t_c
                for j in range(k - 1):
                    mu[k][j], mu[k - 1][j] = mu[k - 1][j], mu[k][j]
                for i_r in range(k + 1, n):
                    old_ik = mu[i_r][k]
                    old_ik1 = mu[i_r][k - 1]
                    mu[i_r][k] = old_ik1 - mu_k * old_ik
                    mu[i_r][k - 1] = old_ik + mu_new * mu[i_r][k]
                nsq[k] = nsq[k] * t_c
                nsq[k - 1] = B_new
                mu[k][k - 1] = mu_new
            k = max(k - 1, 1)
    return B


def solve_ntru_small_lattice(
    text: str,
    matcher: FlagMatcher,
    source: str = "combined",
) -> list[Finding]:
    """Recover ternary NTRU secret f via Coppersmith-Shamir LLL for small ring dimension (N <= 64)."""
    import ast

    m_n = re.search(r"\bN\s*=\s*(\d+)", text)
    m_p = re.search(r"\bp\s*=\s*(\d+)", text)
    m_q = re.search(r"\bq\s*=\s*(\d+)", text)
    m_h = re.search(r"\bh\s*=\s*(\[[^\]]+\])", text)
    m_ct = re.search(r"\bct\s*=\s*(\[\[.*?\]\])", text, re.DOTALL)
    if not (m_n and m_p and m_q and m_h and m_ct):
        return []
    N = int(m_n.group(1))
    p_ntru = int(m_p.group(1))
    q_ntru = int(m_q.group(1))
    if not (8 <= N <= 64) or p_ntru < 2 or q_ntru < 16 or math.gcd(p_ntru, q_ntru) != 1:
        return []
    try:
        h = list(ast.literal_eval(m_h.group(1)))
        ct = list(ast.literal_eval(m_ct.group(1)))
    except (ValueError, SyntaxError):
        return []
    if len(h) != N or not ct:
        return []

    def _poly_mul(a: list[int], b: list[int], mod: int) -> list[int]:
        res = [0] * N
        for i, xv in enumerate(a):
            if xv:
                for j, yv in enumerate(b):
                    res[(i + j) % N] = (res[(i + j) % N] + xv * yv) % mod
        return res

    def _poly_inv(f_coeffs: list[int], mod: int) -> list[int] | None:
        aug = [
            [f_coeffs[(col_out - k) % N] % mod for k in range(N)] + ([1] if col_out == 0 else [0])
            for col_out in range(N)
        ]
        for col in range(N):
            piv = next((r for r in range(col, N) if aug[r][col] != 0), -1)
            if piv == -1:
                return None
            aug[col], aug[piv] = aug[piv], aug[col]
            inv = pow(aug[col][col], -1, mod)
            aug[col] = [(v * inv) % mod for v in aug[col]]
            for r in range(N):
                if r != col and aug[r][col]:
                    fac = aug[r][col]
                    for c2 in range(col, N + 1):
                        aug[r][c2] = (aug[r][c2] - fac * aug[col][c2]) % mod
        return [aug[r][N] for r in range(N)]

    def _center(poly: list[int], mod: int) -> list[int]:
        half = mod // 2
        return [v - mod if v > half else v for v in poly]

    # Support both h = f^-1 * g (mod q) and h = p * f^-1 * g (mod q)
    inv_p = pow(p_ntru, -1, q_ntru)
    h_variants = [[(x * inv_p) % q_ntru for x in h], [x % q_ntru for x in h]]
    for h0 in h_variants:
        basis = [[0] * (2 * N) for _ in range(2 * N)]
        for i in range(N):
            basis[i][i] = 1
            for j in range(N):
                basis[i][N + j] = h0[(j - i) % N]
            basis[N + i][N + i] = q_ntru
        reduced = lll_float64_cohen(basis, delta=0.99, max_steps=120_000)
        for row in reduced[:12]:
            f_cand = row[:N]
            if not (all(v in (-1, 0, 1) for v in f_cand) and any(v != 0 for v in f_cand)):
                continue
            fp_inv = _poly_inv(f_cand, p_ntru)
            if fp_inv is None:
                continue
            bits: list[int] = []
            for e_poly in ct:
                a_poly = _center(_poly_mul(f_cand, e_poly, q_ntru), q_ntru)
                m_poly = _center(_poly_mul(fp_inv, a_poly, p_ntru), p_ntru)
                bits.extend(m_poly)
            bstr = "".join(str(b & 1) for b in bits)
            pt_bytes = bytes(int(bstr[i : i + 8], 2) for i in range(0, len(bstr) - 7, 8))
            txt = pt_bytes.decode("utf-8", errors="ignore").strip("\x00\r\n ")
            flags = matcher.find_flags(txt) or FlagMatcher().find_flags(txt)
            if flags:
                return [
                    Finding(
                        plugin="crypto",
                        title=f"NTRU secret key recovered via LLL (N={N}, p={p_ntru}, q={q_ntru})",
                        detail=f"[{source}] {txt}",
                        confidence="high",
                        flag_candidate=flags[0],
                    )
                ]
    return []


def solve_linear_aes_zero_sbox(
    text: str,
    matcher: FlagMatcher,
    source: str = "combined",
) -> list[Finding]:
    """Break 10-round GF(2)-linear AES (identity SubBytes/S-box) via known-plaintext difference inversion."""
    if "def sub_bytes" not in text or "return state" not in text or "shift_rows" not in text:
        return []
    m_pt = re.search(r"pt\d*\s*=\s*['\"]([0-9a-fA-F]{32})['\"]", text)
    cts = [bytes.fromhex(h) for h in re.findall(r"(?<![0-9a-fA-F])([0-9a-fA-F]{32})(?![0-9a-fA-F])", text)]
    if not m_pt:
        return []
    known_pt = bytes.fromhex(m_pt.group(1))
    cts = [c for c in dict.fromkeys(cts) if c != known_pt]
    if len(cts) < 2:
        return []

    def _inv_shift_rows(s: list[list[int]]) -> list[list[int]]:
        res = [list(r) for r in s]
        res[1] = [s[1][3], s[1][0], s[1][1], s[1][2]]
        res[2] = [s[2][2], s[2][3], s[2][0], s[2][1]]
        res[3] = [s[3][1], s[3][2], s[3][3], s[3][0]]
        return res

    def _gmul(a: int, b: int) -> int:
        p_acc = 0
        for _ in range(8):
            if b & 1:
                p_acc ^= a
            hi = a & 0x80
            a = (a << 1) & 0xFF
            if hi:
                a ^= 0x1B
            b >>= 1
        return p_acc

    def _inv_mix_columns(s: list[list[int]]) -> list[list[int]]:
        ss = [[0] * 4 for _ in range(4)]
        for c in range(4):
            ss[0][c] = _gmul(0x0E, s[0][c]) ^ _gmul(0x0B, s[1][c]) ^ _gmul(0x0D, s[2][c]) ^ _gmul(0x09, s[3][c])
            ss[1][c] = _gmul(0x09, s[0][c]) ^ _gmul(0x0E, s[1][c]) ^ _gmul(0x0B, s[2][c]) ^ _gmul(0x0D, s[3][c])
            ss[2][c] = _gmul(0x0D, s[0][c]) ^ _gmul(0x09, s[1][c]) ^ _gmul(0x0E, s[2][c]) ^ _gmul(0x0B, s[3][c])
            ss[3][c] = _gmul(0x0B, s[0][c]) ^ _gmul(0x0D, s[1][c]) ^ _gmul(0x09, s[2][c]) ^ _gmul(0x0E, s[3][c])
        return ss

    for idx_a in range(len(cts)):
        for idx_b in range(len(cts)):
            if idx_a == idx_b:
                continue
            diff = bytes(x ^ y for x, y in zip(cts[idx_a], cts[idx_b]))
            st = _inv_shift_rows([[diff[r + 4 * c] for c in range(4)] for r in range(4)])
            for _ in range(9):
                st = _inv_mix_columns(st)
                st = _inv_shift_rows(st)
            pt_diff = bytes(st[r][c] for c in range(4) for r in range(4))
            pt_cand = bytes(x ^ y for x, y in zip(known_pt, pt_diff))
            txt = pt_cand.decode("utf-8", errors="ignore").strip("\x00\r\n ")
            flags = matcher.find_flags(txt) or FlagMatcher().find_flags(txt)
            if flags:
                return [
                    Finding(
                        plugin="crypto",
                        title="GF(2)-linear AES (identity S-box) inverted",
                        detail=f"[{source}] {txt}",
                        confidence="high",
                        flag_candidate=flags[0],
                    )
                ]
    return []


def solve_lfsr_python_and_config(
    text: str,
    matcher: FlagMatcher,
    source: str = "combined",
) -> list[Finding]:
    """Solve explicit LFSR+AES configs and small-seed (8-bit) Python LFSR stream ciphers."""
    import ast

    # 1. Explicit LFSR Initial State + LFSR Taps + Encrypted Flag hex -> AES
    m_st = re.search(r"LFSR\s+Initial\s+State\s*:\s*(\[[^\]]+\])", text, re.IGNORECASE)
    m_tp = re.search(r"LFSR\s+Taps\s*:\s*(\[[^\]]+\])", text, re.IGNORECASE)
    m_ef = re.search(r"Encrypted\s+Flag\s*:\s*([0-9a-fA-F]{32,1024})", text, re.IGNORECASE)
    if m_st and m_tp and m_ef and importlib.util.find_spec("Crypto") is not None:
        try:
            init_bits = [int(b) & 1 for b in ast.literal_eval(m_st.group(1))]
            taps = [int(t) for t in ast.literal_eval(m_tp.group(1))]
            enc = bytes.fromhex(m_ef.group(1))
        except (ValueError, SyntaxError):
            init_bits, taps, enc = [], [], b""
        if init_bits and taps and len(enc) % 16 == 0:
            from Crypto.Cipher import AES
            from Crypto.Util.Padding import unpad

            n_len = len(init_bits)
            for rev_tap in (False, True):
                for out_end in ("left", "right"):
                    for shift_dir in ("left", "right"):
                        reg = list(init_bits)
                        out_bits: list[int] = []
                        for _ in range(256):
                            fb = 0
                            for tp in taps:
                                idx = (n_len - 1 - tp) if rev_tap else tp
                                if 0 <= idx < n_len:
                                    fb ^= reg[idx]
                            out_bits.append(reg[0] if out_end == "left" else reg[-1])
                            reg = (reg[1:] + [fb]) if shift_dir == "left" else ([fb] + reg[:-1])
                        for endian in ("msb", "lsb"):
                            kb = bytearray()
                            for bi in range(0, 256, 8):
                                val = 0
                                for k_i in range(8):
                                    val = ((val << 1) | out_bits[bi + k_i]) if endian == "msb" else (val | (out_bits[bi + k_i] << k_i))
                                kb.append(val)
                            k16 = bytes(kb[:16])
                            k32 = bytes(kb[:32])
                            for k_val in (k16, k32, hashlib.sha256(k16).digest()[:16]):
                                for raw_ct, iv in ((enc, None), (enc, b"\x00" * 16), (enc[16:], enc[:16])):
                                    if not raw_ct:
                                        continue
                                    try:
                                        ciph = AES.new(k_val, AES.MODE_ECB) if iv is None else AES.new(k_val, AES.MODE_CBC, iv)
                                        pt = unpad(ciph.decrypt(raw_ct), 16)
                                        txt = pt.decode("utf-8", errors="strict")
                                        flags = matcher.find_flags(txt) or FlagMatcher().find_flags(txt)
                                        if flags:
                                            return [
                                                Finding(
                                                    plugin="crypto",
                                                    title="LFSR-derived AES key decrypted flag",
                                                    detail=f"[{source}] {txt}",
                                                    confidence="high",
                                                    flag_candidate=flags[0],
                                                )
                                            ]
                                    except (ValueError, UnicodeDecodeError):
                                        continue

    # 2. Small-seed (8-bit) Python steplfsr brute force (`lfsr = key & 0xFF`)
    if "steplfsr" in text or ("feedback" in text and "0xFF" in text):
        tap_shifts = [int(x) for x in re.findall(r"\(\s*lfsr\s*>>\s*(\d+)\s*\)\s*&\s*1", text)]
        hx_m = re.findall(r"(?<![0-9a-fA-F])([0-9a-fA-F]{24,512})(?![0-9a-fA-F])", text)
        fb_shift_m = re.search(r"feedback\s*<<\s*(\d+)", text)
        if tap_shifts and hx_m and fb_shift_m:
            top_sh = int(fb_shift_m.group(1))
            if 5 <= top_sh <= 15:
                for hx in hx_m:
                    if len(hx) % 2 != 0:
                        continue
                    ct_b = bytes.fromhex(hx)
                    for seed in range(1 << (top_sh + 1) if top_sh <= 8 else 256):
                        lfsr = seed
                        out = bytearray()
                        for cb in ct_b:
                            fb = 0
                            for sh in tap_shifts:
                                fb ^= (lfsr >> sh) & 1
                            lfsr = (fb << top_sh) | (lfsr >> 1)
                            out.append(cb ^ (lfsr & 0xFF))
                        txt = out.decode("utf-8", errors="ignore")
                        flags = matcher.find_flags(txt) or FlagMatcher().find_flags(txt)
                        if flags and any(
                            fl.split("{", 1)[0].lower() in {"academy", "picoctf", "flag", "ctf"}
                            for fl in flags
                        ):
                            return [
                                Finding(
                                    plugin="crypto",
                                    title=f"Small-state LFSR keystream recovered (seed=0x{seed:02x})",
                                    detail=f"[{source}] {txt}",
                                    confidence="high",
                                    flag_candidate=flags[0],
                                )
                            ]
    return []


def solve_xtraordinary_xor(
    text: str,
    matcher: FlagMatcher,
    source: str = "combined",
) -> list[Finding]:
    """Recover flag from iterated parity-subset XORs with known byte strings + repeating secret key."""
    arr_m = re.search(r"random_strs\s*=\s*\[(.*?)\]", text, re.DOTALL)
    hx_m = re.findall(r"(?<![0-9a-fA-F])([0-9a-fA-F]{24,1024})(?![0-9a-fA-F])", text)
    if not arr_m or not hx_m:
        return []
    r_strs: list[bytes] = []
    seen_s: set[bytes] = set()
    for sm in re.finditer(r"b(['\"])(.*?)\1", arr_m.group(1)):
        b_val = sm.group(2).encode("latin-1")
        if b_val and b_val not in seen_s:
            seen_s.add(b_val)
            r_strs.append(b_val)
    if not (1 <= len(r_strs) <= 10):
        return []

    prefixes = [b"academy{", b"picoCTF{", b"flag{", b"CTF{"]
    for hx in hx_m:
        if len(hx) % 2 != 0:
            continue
        ct = bytes.fromhex(hx)
        for mask in range(1 << len(r_strs)):
            cur = bytearray(ct)
            for idx, rs in enumerate(r_strs):
                if (mask >> idx) & 1:
                    for j in range(len(cur)):
                        cur[j] ^= rs[j % len(rs)]
            for pfx in prefixes:
                if len(cur) <= len(pfx):
                    continue
                k_cand = bytes(cur[i] ^ pfx[i] for i in range(len(pfx)))
                for klen in range(3, len(pfx) + 1):
                    k_sub = k_cand[:klen]
                    if all(k_cand[i] == k_sub[i % klen] for i in range(len(k_cand))):
                        pt = bytes(cur[i] ^ k_sub[i % klen] for i in range(len(cur)))
                        txt = pt.decode("utf-8", errors="ignore")
                        flags = matcher.find_flags(txt) or FlagMatcher().find_flags(txt)
                        if flags and all(32 <= b <= 126 for b in pt):
                            return [
                                Finding(
                                    plugin="crypto",
                                    title=f"Iterated XOR subset + repeating key recovered (key={k_sub!r})",
                                    detail=f"[{source}] {txt}",
                                    confidence="high",
                                    flag_candidate=flags[0],
                                )
                            ]
    return []


def solve_linear_recurrence_matrix(
    text: str,
    matcher: FlagMatcher,
    source: str = "inline",
) -> list[Finding]:
    """Optimize recursive linear recurrences (e.g. Sequences) via k x k binary matrix exponentiation."""
    if "def m_func" not in text and "ENCRYPTED_FLAG" not in text:
        return []
    m_it = re.search(r"ITERS\s*=\s*(?:int\()?\s*([0-9eE.+]+)\s*\)?", text)
    m_vk = re.search(r'VERIF_KEY\s*=\s*["\']([0-9a-fA-F]{32})["\']', text)
    m_ef = re.search(r'bytes\.fromhex\(\s*["\']([0-9a-fA-F]{16,512})["\']\s*\)', text)
    m_mod = re.search(r"sol\s*%\s*\(?\s*10\s*\*\*\s*(\d+)\s*\)?", text)
    if not (m_it and m_vk and m_ef):
        return []

    bases: dict[int, int] = {}
    for bm in re.finditer(r"if\s+\w+\s*==\s*(\d+)\s*:\s*return\s+(-?\d+)", text):
        bases[int(bm.group(1))] = int(bm.group(2))
    # Match sum c * fn(i - k)
    rec_terms: list[tuple[int, int]] = []
    for line in text.splitlines():
        if "return " in line and "m_func" in line:
            for tm in re.finditer(r"([+-]?\s*\d*)\s*\*?\s*m_func\(\s*\w+\s*-\s*(\d+)\s*\)", line):
                coef_s = tm.group(1).replace(" ", "")
                coef = -1 if coef_s == "-" else (1 if coef_s in ("", "+") else int(coef_s))
                rec_terms.append((int(tm.group(2)), coef))
    if not bases or not rec_terms:
        return []

    order = max(lag for lag, _ in rec_terms)
    iters = int(float(m_it.group(1)))
    mod_pow = int(m_mod.group(1)) if m_mod else 10000
    mod_val = 10 ** mod_pow

    M = [[0] * order for _ in range(order)]
    for lag, coef in rec_terms:
        M[0][lag - 1] += coef
    for r_i in range(1, order):
        M[r_i][r_i - 1] = 1

    def _mat_mul(A: list[list[int]], B: list[list[int]]) -> list[list[int]]:
        C = [[0] * order for _ in range(order)]
        for i in range(order):
            for k_i in range(order):
                aik = A[i][k_i]
                if aik:
                    bk = B[k_i]
                    ci = C[i]
                    for j in range(order):
                        ci[j] = (ci[j] + aik * bk[j]) % mod_val
        return C

    res = [[1 if i == j else 0 for j in range(order)] for i in range(order)]
    base = M
    exp = iters - (order - 1)
    if exp < 0:
        return []
    while exp > 0:
        if exp & 1:
            res = _mat_mul(res, base)
        base = _mat_mul(base, base)
        exp >>= 1

    init_vec = [bases.get(order - 1 - k_i, 0) for k_i in range(order)]
    sol = sum(res[0][k_i] * init_vec[k_i] for k_i in range(order)) % mod_val

    old_limit = sys.get_int_max_str_digits()
    try:
        sys.set_int_max_str_digits(max(old_limit, mod_pow + 5000))
        sol_str = str(sol)
        if hashlib.md5(sol_str.encode()).hexdigest() != m_vk.group(1).lower():
            return []
        key = hashlib.sha256(sol_str.encode()).digest()
        ef = bytes.fromhex(m_ef.group(1))
        pt = bytes(a ^ b for a, b in zip(ef, key)).decode("utf-8", errors="ignore")
        flags = matcher.find_flags(pt) or FlagMatcher().find_flags(pt)
        return [
            Finding(
                plugin="crypto",
                title=f"Linear recurrence solved via {order}x{order} matrix exponentiation",
                detail=f"[{source}] {pt}",
                confidence="high" if flags else "medium",
                flag_candidate=flags[0] if flags else None,
            )
        ]
    finally:
        sys.set_int_max_str_digits(old_limit)


def extract_image_text_ocr(image_path: Path) -> str:
    """Optional offline OCR using tesseract if installed, or Windows.Media.Ocr on Windows."""
    tess = shutil.which("tesseract")
    if tess:
        try:
            proc = subprocess.run(
                [tess, str(image_path), "stdout", "--psm", "6"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except Exception:
            pass
    if sys.platform == "win32" and image_path.is_file():
        abs_p = str(image_path.resolve()).replace("'", "''")
        ps_cmd = (
            "Add-Type -AssemblyName System.Runtime.WindowsRuntime;"
            "$null=[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime];"
            "$null=[Windows.Graphics.Imaging.BitmapDecoder,Windows.Graphics,ContentType=WindowsRuntime];"
            "$null=[Windows.Media.Ocr.OcrEngine,Windows.Media.Ocr,ContentType=WindowsRuntime];"
            "function Aw($t,$r){([System.WindowsRuntimeSystemExtensions].GetMethods()|Where-Object{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'})[0].MakeGenericMethod($r).Invoke($null,@($t))};"
            "$e=[Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages();"
            f"$f=(Aw ([Windows.Storage.StorageFile]::GetFileFromPathAsync('{abs_p}')) ([Windows.Storage.StorageFile])).GetAwaiter().GetResult();"
            "$s=(Aw ($f.OpenAsync([Windows.Storage.FileAccessMode]::Read)) ([Windows.Storage.Streams.IRandomAccessStream])).GetAwaiter().GetResult();"
            "$d=(Aw ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($s)) ([Windows.Graphics.Imaging.BitmapDecoder])).GetAwaiter().GetResult();"
            "$b=(Aw ($d.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])).GetAwaiter().GetResult();"
            "$o=(Aw ($e.RecognizeAsync($b)) ([Windows.Media.Ocr.OcrResult])).GetAwaiter().GetResult();"
            "Write-Output $o.Text"
        )
        try:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=12,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except Exception:
            pass
    return ""


def solve_kronecker_lagrange_interpolation(
    points_path: Path,
    source_text: str,
    matcher: FlagMatcher,
) -> list[Finding]:
    """Interpolate large consecutive modular point sets (0..n-1, y_i mod p) via Kronecker subproduct tree."""
    m_mod = re.search(r"\bMOD\s*=\s*(\d+)", source_text)
    if not m_mod or not points_path.is_file() or points_path.stat().st_size > 10 * 1024 * 1024:
        return []
    mod = int(m_mod.group(1))
    ys: list[int] = []
    for expected_x, ln in enumerate(points_path.open("r", encoding="utf-8", errors="ignore")):
        parts = ln.strip().split()
        if not parts:
            continue
        if len(parts) != 2:
            return []
        try:
            x_val = int(parts[0])
            y_val = int(parts[1])
        except ValueError:
            return []
        if x_val != expected_x:
            return []
        ys.append(y_val)
    n = len(ys)
    if n < 16 or n > 150_000:
        return []

    fact = [1] * (n + 1)
    for i in range(1, n + 1):
        fact[i] = (fact[i - 1] * i) % mod
    inv_fact = [1] * (n + 1)
    inv_fact[n] = pow(fact[n], -1, mod)
    for i in range(n, 0, -1):
        inv_fact[i - 1] = (inv_fact[i] * i) % mod

    ws = [0] * n
    for k in range(n):
        w = (inv_fact[k] * inv_fact[n - 1 - k]) % mod
        if (n - 1 - k) & 1:
            w = (mod - w) % mod
        ws[k] = (w * ys[k]) % mod

    bstep = max(8, (math.ceil(math.log2(max(2, n))) + 2 * mod.bit_length() + 7) // 8)
    old_limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(0)
    try:
        def _mul(a: list[int], b: list[int]) -> list[int]:
            la, lb = len(a), len(b)
            if la == 0 or lb == 0:
                return []
            if la <= 32 or lb <= 32:
                res = [0] * (la + lb - 1)
                for i, av in enumerate(a):
                    if av:
                        for j, bv in enumerate(b):
                            res[i + j] = (res[i + j] + av * bv) % mod
                return res
            ba = b"".join((v % mod).to_bytes(bstep, "little") for v in a)
            bb = b"".join((v % mod).to_bytes(bstep, "little") for v in b)
            ic = int.from_bytes(ba, "little") * int.from_bytes(bb, "little")
            out_len = la + lb - 1
            bc = ic.to_bytes(out_len * bstep + 2, "little")
            fb = int.from_bytes
            return [fb(bc[i * bstep : (i + 1) * bstep], "little") % mod for i in range(out_len)]

        def _add(a: list[int], b: list[int]) -> list[int]:
            if len(a) < len(b):
                a, b = b, a
            res = list(a)
            for i, v in enumerate(b):
                res[i] = (res[i] + v) % mod
            return res

        def _interp(l: int, r: int) -> tuple[list[int], list[int]]:
            if r - l == 1:
                return [ws[l]], [(-l) % mod, 1]
            mid = (l + r) // 2
            nl, dl = _interp(l, mid)
            nr, dr = _interp(mid, r)
            return _add(_mul(nl, dr), _mul(nr, dl)), _mul(dl, dr)

        num, _ = _interp(0, n)
        payload = bytes(v & 0xFF for v in num[:-1])
    finally:
        sys.set_int_max_str_digits(old_limit)

    flags = matcher.find_flags_bytes(payload) or FlagMatcher().find_flags_bytes(payload)
    ocr_txt = ""
    if payload.startswith((b"BM", b"\x89PNG", b"\xff\xd8\xff")) and importlib.util.find_spec("PIL") is not None:
        from PIL import Image, ImageOps

        with tempfile.TemporaryDirectory(prefix="ctf_kronecker_") as td:
            img_p = Path(td) / "reconstructed.bmp"
            img_p.write_bytes(payload)
            png_p = Path(td) / "ocr_ready.png"
            im = Image.open(img_p).convert("L")
            im = ImageOps.expand(im, border=24, fill=255)
            im.resize((im.width * 2, im.height * 2), Image.Resampling.BICUBIC).save(png_p)
            ocr_txt = extract_image_text_ocr(png_p)
            if ocr_txt:
                flags.extend(matcher.find_flags(ocr_txt))

    return [
        Finding(
            plugin="crypto",
            title=f"Kronecker modular Lagrange interpolation solved ({n} points)",
            detail=(
                f"Recovered {len(payload)} bytes (magic={payload[:4]!r})"
                + (f"; OCR={ocr_txt[:140]!r}" if ocr_txt else "")
            ),
            confidence="high",
            flag_candidate=flags[0] if flags else None,
            data={"bytes_len": len(payload), "ocr_text": ocr_txt},
        )
    ]


_AES_SBOX = (
    0x63,0x7C,0x77,0x7B,0xF2,0x6B,0x6F,0xC5,0x30,0x01,0x67,0x2B,0xFE,0xD7,0xAB,0x76,
    0xCA,0x82,0xC9,0x7D,0xFA,0x59,0x47,0xF0,0xAD,0xD4,0xA2,0xAF,0x9C,0xA4,0x72,0xC0,
    0xB7,0xFD,0x93,0x26,0x36,0x3F,0xF7,0xCC,0x34,0xA5,0xE5,0xF1,0x71,0xD8,0x31,0x15,
    0x04,0xC7,0x23,0xC3,0x18,0x96,0x05,0x9A,0x07,0x12,0x80,0xE2,0xEB,0x27,0xB2,0x75,
    0x09,0x83,0x2C,0x1A,0x1B,0x6E,0x5A,0xA0,0x52,0x3B,0xD6,0xB3,0x29,0xE3,0x2F,0x84,
    0x53,0xD1,0x00,0xED,0x20,0xFC,0xB1,0x5B,0x6A,0xCB,0xBE,0x39,0x4A,0x4C,0x58,0xCF,
    0xD0,0xEF,0xAA,0xFB,0x43,0x4D,0x33,0x85,0x45,0xF9,0x02,0x7F,0x50,0x3C,0x9F,0xA8,
    0x51,0xA3,0x40,0x8F,0x92,0x9D,0x38,0xF5,0xBC,0xB6,0xDA,0x21,0x10,0xFF,0xF3,0xD2,
    0xCD,0x0C,0x13,0xEC,0x5F,0x97,0x44,0x17,0xC4,0xA7,0x7E,0x3D,0x64,0x5D,0x19,0x73,
    0x60,0x81,0x4F,0xDC,0x22,0x2A,0x90,0x88,0x46,0xEE,0xB8,0x14,0xDE,0x5E,0x0B,0xDB,
    0xE0,0x32,0x3A,0x0A,0x49,0x06,0x24,0x5C,0xC2,0xD3,0xAC,0x62,0x91,0x95,0xE4,0x79,
    0xE7,0xC8,0x37,0x6D,0x8D,0xD5,0x4E,0xA9,0x6C,0x56,0xF4,0xEA,0x65,0x7A,0xAE,0x08,
    0xBA,0x78,0x25,0x2E,0x1C,0xA6,0xB4,0xC6,0xE8,0xDD,0x74,0x1F,0x4B,0xBD,0x8B,0x8A,
    0x70,0x3E,0xB5,0x66,0x48,0x03,0xF6,0x0E,0x61,0x35,0x57,0xB9,0x86,0xC1,0x1D,0x9E,
    0xE1,0xF8,0x98,0x11,0x69,0xD9,0x8E,0x94,0x9B,0x1E,0x87,0xE9,0xCE,0x55,0x28,0xDF,
    0x8C,0xA1,0x89,0x0D,0xBF,0xE6,0x42,0x68,0x41,0x99,0x2D,0x0F,0xB0,0x54,0xBB,0x16,
)
_HW_BYTE = tuple(bin(i).count("1") for i in range(256))


def solve_aes_cpa_traces(
    trace_paths: list[Path],
    matcher: FlagMatcher,
    req_prefix: str | None = None,
) -> list[Finding]:
    """Perform AES-128 first-round SubBytes Correlation Power Analysis (CPA) on power traces."""
    import ast

    pts: list[bytes] = []
    traces: list[list[float]] = []
    for p in trace_paths:
        if not p.is_file() or p.suffix.lower() != ".txt":
            continue
        txt = p.read_text(encoding="utf-8", errors="ignore")
        mp = re.search(r"Plaintext\s*:\s*([0-9a-fA-F]{32})", txt)
        mt = re.search(r"Power\s+trace\s*:\s*(\[[^\]]+\])", txt)
        if mp and mt:
            try:
                pts.append(bytes.fromhex(mp.group(1)))
                traces.append([float(v) for v in ast.literal_eval(mt.group(1))])
            except (ValueError, SyntaxError):
                continue
    if len(pts) < 12 or not traces or not traces[0]:
        return []
    n_tr = len(traces)
    n_samp = len(traces[0])
    if any(len(tr) != n_samp for tr in traces) or n_samp > 8000:
        return []

    col_zs: list[tuple[float, ...]] = []
    for t in range(n_samp):
        col = [traces[i][t] for i in range(n_tr)]
        mu = sum(col) / n_tr
        norm = math.sqrt(sum((v - mu) ** 2 for v in col)) or 1.0
        col_zs.append(tuple((v - mu) / norm for v in col))

    mul = operator.mul
    key_bytes: list[int] = []
    corrs: list[float] = []
    for b_idx in range(16):
        h_zs: list[tuple[float, ...]] = []
        for k in range(256):
            h = [_HW_BYTE[_AES_SBOX[pts[i][b_idx] ^ k]] for i in range(n_tr)]
            mu = sum(h) / n_tr
            norm = math.sqrt(sum((v - mu) ** 2 for v in h)) or 1.0
            h_zs.append(tuple((v - mu) / norm for v in h))
        best_c = -1.0
        best_k = 0
        for cz in col_zs:
            for k in range(256):
                c_val = abs(sum(map(mul, h_zs[k], cz)))
                if c_val > best_c:
                    best_c = c_val
                    best_k = k
        key_bytes.append(best_k)
        corrs.append(best_c)

    key_hex = bytes(key_bytes).hex()
    pfx = req_prefix or matcher.prefix or "academy"
    cand = f"{pfx}{{{key_hex}}}"
    flags = matcher.find_flags(cand) or [cand]
    avg_corr = sum(corrs) / 16.0
    return [
        Finding(
            plugin="crypto",
            title=f"AES-128 key recovered via Correlation Power Analysis ({n_tr} traces)",
            detail=f"key={key_hex} avg_peak_corr={avg_corr:.3f}",
            confidence="high" if avg_corr >= 0.35 else "medium",
            flag_candidate=flags[0],
            data={"aes_key_hex": key_hex, "avg_corr": round(avg_corr, 3)},
        )
    ]


def solve_aes_abc_ppm(
    ppm_path: Path,
    source_text: str,
    matcher: FlagMatcher,
) -> list[Finding]:
    """Undo Addition Block Chaining (prev + curr mod 2^128) on ECB-encrypted PPM images."""
    if not ppm_path.is_file() or ("prev_blk" not in source_text and "aes_abc" not in source_text.lower()):
        return []
    raw = ppm_path.read_bytes()
    if not raw.startswith((b"P6", b"P5")):
        return []
    idx = 0
    for _ in range(3):
        nl = raw.find(b"\n", idx)
        if nl == -1:
            return []
        idx = nl + 1
    hdr, body = raw[:idx], raw[idx:]
    n_blks = len(body) // 16
    if n_blks < 16:
        return []
    umax = 1 << 128
    blocks = [int.from_bytes(body[i * 16 : (i + 1) * 16], "big") for i in range(n_blks)]
    ecb_blks = [((blocks[i + 1] - blocks[i]) % umax).to_bytes(16, "big") for i in range(n_blks - 1)]
    top_bg = {b for b, _ in Counter(ecb_blks).most_common(6)}
    ocr_txt = ""
    flags: list[str] = []
    if importlib.util.find_spec("PIL") is not None:
        from PIL import Image

        with tempfile.TemporaryDirectory(prefix="ctf_abc_") as td:
            bin_ppm = Path(td) / "bin.ppm"
            out_body = bytearray(b"\xff" * 16)
            for blk in ecb_blks:
                out_body.extend(b"\xff" * 16 if blk in top_bg else b"\x00" * 16)
            if len(out_body) < len(body):
                out_body.extend(b"\xff" * (len(body) - len(out_body)))
            bin_ppm.write_bytes(hdr + bytes(out_body[: len(body)]))
            png_p = Path(td) / "bin.png"
            with Image.open(bin_ppm) as img_ppm:
                img_ppm.convert("L").save(png_p)
            ocr_txt = extract_image_text_ocr(png_p)
            if ocr_txt:
                flags = matcher.find_flags(ocr_txt) or FlagMatcher().find_flags(ocr_txt)

    return [
        Finding(
            plugin="crypto",
            title=f"AES-ABC Addition Block Chaining reversed to ECB blocks ({n_blks - 1} blocks)",
            detail=f"[{ppm_path.name}] unique_blocks={len(set(ecb_blks))}" + (f"; OCR={ocr_txt[:140]!r}" if ocr_txt else ""),
            confidence="high",
            flag_candidate=flags[0] if flags else None,
            artifact_path=str(ppm_path),
            data={"unique_blocks": len(set(ecb_blks)), "ocr_text": ocr_txt},
        )
    ]


def solve_pixelated_images(
    image_paths: list[Path],
    matcher: FlagMatcher,
) -> list[Finding]:
    """Combine equal-dimension visual-crypto image pairs via mod-256 sum and XOR + optional OCR."""
    if len(image_paths) < 2 or importlib.util.find_spec("PIL") is None:
        return []
    from PIL import Image

    loaded: list[tuple[Path, Image.Image]] = []
    for p in image_paths[:4]:
        try:
            loaded.append((p, Image.open(p).convert("RGB")))
        except Exception:
            continue
    findings: list[Finding] = []
    for i in range(len(loaded)):
        for j in range(i + 1, len(loaded)):
            pa, ia = loaded[i]
            pb, ib = loaded[j]
            if ia.size != ib.size:
                continue
            ba, bb = ia.tobytes(), ib.tobytes()
            with tempfile.TemporaryDirectory(prefix="ctf_pix_") as td:
                for op_name, combined in (
                    ("mod256_sum", bytes((x + y) & 0xFF for x, y in zip(ba, bb))),
                    ("xor", bytes(x ^ y for x, y in zip(ba, bb))),
                ):
                    img_out = Image.frombytes("RGB", ia.size, combined)
                    out_p = Path(td) / f"{op_name}.png"
                    img_out.resize((ia.width * 2, ia.height * 2), Image.Resampling.BICUBIC).save(out_p)
                    ocr_txt = extract_image_text_ocr(out_p)
                    flags = (matcher.find_flags(ocr_txt) or FlagMatcher().find_flags(ocr_txt)) if ocr_txt else []
                    if flags:
                        findings.append(
                            Finding(
                                plugin="crypto",
                                title=f"Visual cryptography ({op_name}) recovered via OCR",
                                detail=f"{pa.name} + {pb.name} -> {ocr_txt[:160]}",
                                confidence="high",
                                flag_candidate=flags[0],
                            )
                        )
                        return findings
    return findings
