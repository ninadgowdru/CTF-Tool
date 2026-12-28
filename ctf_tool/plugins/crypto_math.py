"""Advanced pure-Python cryptography solvers: MT19937, AES-GCM GHASH, ECC DLP/Pohlig-Hellman, LLL, and optional SymPy/Sage backends."""

from __future__ import annotations

import importlib.util
import math
import random
import re
import shutil
import subprocess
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


_EN_COMMON_TRIGRAMS = {
    "the": 5.0, "and": 4.0, "ing": 3.5, "her": 2.5, "ere": 2.5, "ent": 2.5,
    "tha": 2.5, "nth": 2.2, "was": 2.2, "eth": 2.0, "for": 2.5, "dth": 1.8,
    "ion": 2.5, "tio": 2.5, "hat": 2.2, "his": 2.0, "thi": 2.2, "you": 2.0,
    "flag": 8.0, "key": 4.0, "ctf": 5.0,
}


def _trigram_score(s: str) -> float:
    low = "".join(ch for ch in s.lower() if "a" <= ch <= "z" or ch == " ")
    score = 0.0
    for tg, w in _EN_COMMON_TRIGRAMS.items():
        if tg in low:
            score += w * low.count(tg)
    return score / max(1, len(low) / 10.0)


def solve_substitution_cipher(
    text: str,
    matcher: FlagMatcher,
    source: str = "inline",
) -> list[Finding]:
    """Deterministic frequency-seeded hill-climbing solver for monoalphabetic substitution ciphers."""
    letters = [c.upper() for c in text if c.isalpha() and ord(c) < 128]
    if len(letters) < 80 or len(letters) > 60_000:
        return []
    # Skip if input already looks like fluent English or source code
    sample = text[:2000]
    if any(tok in sample for tok in ("def ", "import ", "function ", "-----BEGIN ", "#include", "<html>")):
        return []
    if _trigram_score(sample) >= 5.0:
        return []

    en_freq = "ETAOINSHRDLCUMWFGYPBVKJXQZ"
    counts: dict[str, int] = {ch: 0 for ch in en_freq}
    for ch in letters:
        counts[ch] += 1
    cipher_order = sorted(en_freq, key=lambda c: (-counts[c], c))
    mapping = {c_ch: p_ch for c_ch, p_ch in zip(cipher_order, en_freq)}

    def apply_map(txt: str, mp: dict[str, str]) -> str:
        out: list[str] = []
        for ch in txt:
            u = ch.upper()
            if u in mp:
                p = mp[u]
                out.append(p.lower() if ch.islower() else p)
            else:
                out.append(ch)
        return "".join(out)

    cur_txt = apply_map(sample, mapping)
    best_score = _trigram_score(cur_txt)
    best_map = dict(mapping)

    # Deterministic pairwise swaps over top frequent letters
    rng = random.Random(1337)
    for step in range(450):
        a, b = rng.sample(en_freq[:20], 2)
        cand_map = dict(best_map)
        cand_map[a], cand_map[b] = cand_map[b], cand_map[a]
        sc = _trigram_score(apply_map(sample, cand_map))
        if sc > best_score:
            best_score = sc
            best_map = cand_map

    decoded_full = apply_map(text[:8000], best_map)
    flags = matcher.find_flags(decoded_full)
    if flags or best_score >= 6.5:
        return [
            Finding(
                plugin="crypto",
                title="Monoalphabetic substitution frequency/hill-climb decode",
                detail=f"[{source}] score={best_score:.2f} sample={decoded_full[:160]!r}",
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
    """Optional SymPy integer root solver with pure-Python small-root fallback."""
    if importlib.util.find_spec("sympy") is not None:
        code = (
            "import json, sympy as sp\n"
            f"coeffs = {coeffs_low_to_high!r}\n"
            "x = sp.Symbol('x')\n"
            "poly = sum(c * (x ** i) for i, c in enumerate(coeffs))\n"
            "roots = [int(r) for r in sp.real_roots(poly) if r.is_integer]\n"
            "print(json.dumps(roots))\n"
        )
        rc, out, _ = run_python_solver_isolated(code, timeout_s=5.0)
        if rc == 0 and out.strip():
            import json
            return list(json.loads(out.strip()))
    # Pure-Python rational-root test on constant term divisors (for small fallback cases)
    c0 = abs(coeffs_low_to_high[0]) if coeffs_low_to_high else 0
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
) -> list[Finding]:
    """Recover RSA private keys from PEM blocks (incl. hex/b64 metadata) and decrypt binary/text ciphertexts."""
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
            except Exception:
                continue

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
