"""Tests for M3 advanced cryptography solvers (MT19937, AES-GCM, ECC, LLL, cross-file, optional CAS)."""

from __future__ import annotations

import random
from pathlib import Path

from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.runner import execute_pipeline
from ctf_tool.plugins.crypto_math import (
    backend_capabilities,
    gf128_mul,
    recover_gcm_h_one_block_reuse,
    solve_aes_gcm_text,
    solve_ecc_text,
    solve_knapsack_lll,
    solve_mt19937_text,
    sympy_solve_integer_roots,
)


def test_mt19937_state_recovery_from_624_outputs() -> None:
    rng = random.Random(133742)
    outputs = [rng.getrandbits(32) for _ in range(626)]
    expected_next = [rng.getrandbits(32) for _ in range(3)]
    blob = "\n".join(str(x) for x in outputs)
    findings = solve_mt19937_text(blob)
    assert len(findings) == 1
    assert findings[0].data["next_32bit_outputs"] == expected_next


def test_aes_gcm_forbidden_attack_recovers_ghash_key() -> None:
    h_secret = 0x66E94BD4EF8A2C3B884CFA59CA342B2E
    # NIST GCMGHASH with identical length block L and two 16-byte ciphertexts C1, C2:
    # T_i = S ^ (C_i * H^2 ^ L * H) -> T1^T2 = (C1^C2) * H^2
    c1 = bytes.fromhex("0388dace60b6a392f328c2b971b2fe78")
    c2 = bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")
    s_mask = 0x58E2FCBCEFA7E3061367F1D57A4E7455
    l_blk = 128
    h_sq = gf128_mul(h_secret, h_secret)
    t1 = (s_mask ^ gf128_mul(int.from_bytes(c1, "big"), h_sq) ^ gf128_mul(l_blk, h_secret)).to_bytes(16, "big")
    t2 = (s_mask ^ gf128_mul(int.from_bytes(c2, "big"), h_sq) ^ gf128_mul(l_blk, h_secret)).to_bytes(16, "big")

    recovered = recover_gcm_h_one_block_reuse(c1, t1, c2, t2)
    assert recovered == h_secret

    txt = f"c1 = {c1.hex()}\nt1 = {t1.hex()}\nc2 = {c2.hex()}\nt2 = {t2.hex()}\n"
    res = solve_aes_gcm_text(txt)
    assert res and res[0].data["gcm_h"] == f"{h_secret:032x}"


def test_ecc_pohlig_hellman_and_bsgs() -> None:
    # Small Weierstrass curve y^2 = x^3 + 2x + 3 mod 97 (point order test)
    from ctf_tool.plugins.crypto_math import ShortWeierstrassCurve

    p, a, b = 97, 2, 3
    curve = ShortWeierstrassCurve(p, a, b)
    G = (3, 6)
    # Find true order of G
    cur = G
    order = 1
    while cur is not None:
        cur = curve.add(cur, G)
        order += 1
    secret_k = 19 % order
    Q = curve.mul(secret_k, G)
    assert Q is not None

    txt = f"p={p}\na={a}\nb={b}\ngx={G[0]}\ngy={G[1]}\nqx={Q[0]}\nqy={Q[1]}\norder={order}"
    findings = solve_ecc_text(txt)
    assert findings and int(findings[0].data["k"]) == secret_k


def test_lll_merkle_hellman_knapsack_and_optional_cas() -> None:
    weights = [2, 7, 11, 21, 42, 89, 180, 354]
    bits = [1, 0, 1, 1, 0, 0, 1, 0]
    target = sum(b * w for b, w in zip(bits, weights))
    assert solve_knapsack_lll(weights, target) == bits

    caps = backend_capabilities()
    assert isinstance(caps["sympy"], bool) and isinstance(caps["sage"], bool)
    # Roots of (x - 3)(x + 5) = x^2 + 2x - 15 -> coeffs [-15, 2, 1]
    assert sympy_solve_integer_roots([-15, 2, 1]) == [-5, 3]


def test_cross_file_rsa_correlation_in_pipeline(tmp_path: Path) -> None:
    n = 2 ** 512 + 15
    c = pow(int.from_bytes(b"CTF{cross_file_rsa_ok}", "big"), 3)
    chal_py = tmp_path / "chal.py"
    out_txt = tmp_path / "output.txt"
    chal_py.write_text("e = 3\n# pow(m, e, n)\n", encoding="utf-8")
    out_txt.write_text(f"n = {n}\nc = {c}\n", encoding="utf-8")

    reg = PluginRegistry()
    reg.load_builtin_plugins()
    rep = execute_pipeline(ChallengeContext(files=[chal_py, out_txt], flag_prefix="CTF"), reg)
    assert "CTF{cross_file_rsa_ok}" in rep.flags_found
