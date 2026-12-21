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
        "sympy": importlib.util.find_spec("sympy") is not None,
        "sage": shutil.which("sage") is not None,
    }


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
