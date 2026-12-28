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


def test_real_engines_sympy_aes_lfsr_coppersmith_and_z3() -> None:
    import base64
    from ctf_tool.core.flag import FlagMatcher
    from ctf_tool.plugins.crypto_math import (
        coppersmith_univariate_small_roots,
        solve_lfsr_known_plaintext,
        solve_python_cipher_z3,
        solve_symmetric_cipher_params,
        sympy_factor_int,
    )

    caps = backend_capabilities()
    # 1. SymPy RSA medium factoring
    if caps["sympy"]:
        p1, p2 = 1099511627791, 1099511627803
        assert sympy_factor_int(p1 * p2) == [p1, p2]

    # 2. Coppersmith univariate small root (m0 + x)^3 = c mod N
    n_cop = 1000000007 * 1000000009
    m0 = 900000000000
    x_secret = 42
    c_cop = pow(m0 + x_secret, 3, n_cop)
    # Expand (m0 + x)^3 - c = (m0^3 - c) + 3*m0^2*x + 3*m0*x^2 + x^3
    roots = coppersmith_univariate_small_roots([(m0 ** 3 - c_cop) % n_cop, (3 * m0 * m0) % n_cop, (3 * m0) % n_cop, 1], n_cop, bound_x=100)
    assert x_secret in roots

    # 3. PyCryptodome AES-CBC decryption from source parameters
    if caps["pycryptodome"]:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad

        key = b"0123456789abcdef"
        iv = b"fedcba9876543210"
        ct = AES.new(key, AES.MODE_CBC, iv=iv).encrypt(pad(b"CTF{aes_cbc_pycryptodome_ok}", 16))
        src = f"key = bytes.fromhex({key.hex()!r})\niv = bytes.fromhex({iv.hex()!r})\nct = {base64.b64encode(ct).decode()!r}\n"
        aes_hits = solve_symmetric_cipher_params(src, FlagMatcher(prefix="CTF"))
        assert any(f.flag_candidate == "CTF{aes_cbc_pycryptodome_ok}" for f in aes_hits)

    # 4. GF(2) LFSR Berlekamp-Massey recovery from known prefix
    pt = b"CTF{lfsr_berlekamp_massey_ok}"
    # 8-bit Galois/Fibonacci taps: bit_i = bit_{i-8} ^ bit_{i-6} ^ bit_{i-5} ^ bit_{i-4}
    bits = [1, 0, 1, 1, 0, 1, 0, 1]
    for i in range(8, len(pt) * 8):
        bits.append(bits[i - 8] ^ bits[i - 6] ^ bits[i - 5] ^ bits[i - 4])
    ks = bytes(sum((bits[i * 8 + b] << b) for b in range(8)) for i in range(len(pt)))
    ct_lfsr = bytes(a ^ b for a, b in zip(pt, ks))
    lfsr_hits = solve_lfsr_known_plaintext(ct_lfsr, FlagMatcher(prefix="CTF"), "stream.bin")
    assert any(f.flag_candidate == "CTF{lfsr_berlekamp_massey_ok}" for f in lfsr_hits)

    # 5. Z3 BitVec symbolic Python cipher inversion
    if caps["z3"]:
        src_z3 = "enc = [(ord(c) ^ 0x2A) + i for i, c in enumerate(flag)]"
        target_arr = [(ord(c) ^ 0x2A) + i for i, c in enumerate("CTF{z3_cipher_ok}")]
        z3_hits = solve_python_cipher_z3(src_z3, f"out = {target_arr}", FlagMatcher(prefix="CTF"))
        assert any(f.flag_candidate == "CTF{z3_cipher_ok}" for f in z3_hits)


def test_cross_file_jpeg_hex_private_key_decrypts_binary_ciphertext(tmp_path: Path) -> None:
    import importlib.util

    if importlib.util.find_spec("Crypto") is None:
        return
    from Crypto.Cipher import PKCS1_v1_5
    from Crypto.PublicKey import RSA

    rsa_key = RSA.generate(1024)
    pem_bytes = rsa_key.export_key("PEM")
    hex_comment = pem_bytes.hex().encode("ascii")
    # Minimal JPEG bytes + COM segment (0xFFFE) carrying hex-encoded PEM private key
    jpeg_bytes = (
        b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
        + b"\xff\xfe" + len(hex_comment + b"\x00\x00") .to_bytes(2, "big") + hex_comment
        + b"\xff\xd9"
    )
    img_path = tmp_path / "cover.jpg"
    img_path.write_bytes(jpeg_bytes)

    ct_bytes = PKCS1_v1_5.new(rsa_key.public_key()).encrypt(b"academy{rsa_key_in_img_ok}")
    enc_path = tmp_path / "flag.enc"
    enc_path.write_bytes(ct_bytes)

    reg = PluginRegistry()
    reg.load_builtin_plugins()
    rep = execute_pipeline(ChallengeContext(files=[enc_path, img_path]), reg)
    assert "academy{rsa_key_in_img_ok}" in rep.flags_found


def test_diffie_hellman_leaked_exponent_and_placeholder_rejection(tmp_path: Path) -> None:
    p = (1 << 127) - 1
    g = 2
    a = 1234567890123456789
    b = 9876543210987654321
    A = pow(g, a, p)
    shared = pow(A, b, p)
    flag_ct = bytes(ch ^ (shared % 256) for ch in b"academy{dh_shared_ok}")

    src_py = tmp_path / "encrypt.py"
    msg_txt = tmp_path / "message.txt"
    src_py.write_text('flag = b"academy{...}"\n# encrypted via shared % 256\n', encoding="utf-8")
    msg_txt.write_text(f"g = {g}\np = {p}\nA = {A}\nb = {b}\nenc = {flag_ct.hex()}\n", encoding="utf-8")

    reg = PluginRegistry()
    reg.load_builtin_plugins()
    rep = execute_pipeline(ChallengeContext(files=[src_py, msg_txt]), reg)
    assert "academy{dh_shared_ok}" in rep.flags_found
    assert "academy{...}" not in rep.flags_found
