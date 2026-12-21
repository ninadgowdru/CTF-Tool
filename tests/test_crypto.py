"""Tests for the CryptoPlugin (encodings, XOR, and RSA math)."""

from __future__ import annotations

import base64
import math

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.plugins.crypto import (
    CryptoPlugin,
    decode_pipeline,
    solve_repeating_key_xor,
    solve_rsa_text,
    solve_single_byte_xor,
)


def _caesar_enc(text: str, shift: int) -> str:
    out = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def test_layered_encoding_decoder() -> None:
    flag = "CTF{layered_decode_success}"
    step1 = _caesar_enc(flag, 13)
    step2 = base64.b64encode(step1.encode()).decode()
    step3 = step2.encode().hex()

    matcher = FlagMatcher(prefix="CTF")
    hits = decode_pipeline(step3, matcher)
    assert any(flag in h.flags for h in hits)


def test_single_byte_xor() -> None:
    plaintext = b"Congratulations, the flag is CTF{xor_frequency_win}!"
    cipher = bytes(b ^ 0x5A for b in plaintext)
    matcher = FlagMatcher(prefix="CTF")
    findings = solve_single_byte_xor(cipher, matcher)
    assert any(f.flag_candidate == "CTF{xor_frequency_win}" for f in findings)


def test_rsa_small_e() -> None:
    m = int.from_bytes(b"CTF{small_e}", "big")
    e = 3
    p = 100000000000000000000000000000000000000000000000151
    q = 100000000000000000000000000000000000000000000000241
    n = p * q
    c = pow(m, e, n)
    text = f"n = {n}\ne = {e}\nc = {c}\n"
    findings = solve_rsa_text(text, FlagMatcher(prefix="CTF"))
    assert any(f.flag_candidate == "CTF{small_e}" for f in findings)


def test_rsa_fermat_close_primes() -> None:
    p = 1000000007
    q = 1000000087
    n = p * q
    e = 65537
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    m = int.from_bytes(b"CTF{fm}", "big")
    c = pow(m, e, n)
    text = f"n={n}\ne={e}\nc={c}"
    findings = solve_rsa_text(text, FlagMatcher(prefix="CTF"))
    assert any(f.flag_candidate == "CTF{fm}" for f in findings)


def test_rsa_wiener_small_d() -> None:
    p = 1000000007
    q = 1500000001
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 7
    while math.gcd(d, phi) != 1:
        d += 2
    e = pow(d, -1, phi)
    m = int.from_bytes(b"CTF{w}", "big")
    assert m < n
    c = pow(m, e, n)
    findings = solve_rsa_text(f"n={n}\ne={e}\nc={c}", FlagMatcher(prefix="CTF"))
    assert any(f.flag_candidate == "CTF{w}" for f in findings)


def test_crypto_plugin_run() -> None:
    encoded = base64.b32encode(b"CTF{base32_ok}").decode()
    ctx = ChallengeContext(text=encoded, flag_prefix="CTF")
    res = CryptoPlugin().run(ctx)
    assert res.ran
    assert any(f.flag_candidate == "CTF{base32_ok}" for f in res.findings)


def test_base85_decimal_and_railfence() -> None:
    matcher = FlagMatcher(prefix="CTF")
    b85 = base64.b85encode(b"CTF{base85_win}").decode()
    assert any("CTF{base85_win}" in h.flags for h in decode_pipeline(b85, matcher))

    dec = " ".join(str(b) for b in b"CTF{dec_ascii}")
    assert any("CTF{dec_ascii}" in h.flags for h in decode_pipeline(dec, matcher))

    # Rail fence 3-rail encryption of "CTF{rail_fence_ok}"
    plain = "CTF{rail_fence_ok}"
    rails: list[list[str]] = [[], [], []]
    r, step = 0, 1
    for ch in plain:
        rails[r].append(ch)
        if r == 0:
            step = 1
        elif r == 2:
            step = -1
        r += step
    rf_cipher = "".join("".join(row) for row in rails)
    assert any(plain in h.flags for h in decode_pipeline(rf_cipher, matcher))


def test_repeating_key_xor() -> None:
    plain = b"Welcome to the challenge! The secret flag is CTF{repeating_xor_key_ok}."
    key = b"K3Y!"
    cipher = bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))
    findings = solve_repeating_key_xor(cipher, FlagMatcher(prefix="CTF"))
    assert any(f.flag_candidate == "CTF{repeating_xor_key_ok}" for f in findings)


def test_rsa_common_modulus_hastad_and_pollard() -> None:
    matcher = FlagMatcher(prefix="CTF")
    # Common Modulus
    p, q = 1000000007, 1500000001
    n = p * q
    m = int.from_bytes(b"CTF{cm}", "big")
    e1, e2 = 17, 65537
    c1, c2 = pow(m, e1, n), pow(m, e2, n)
    cm_text = f"n={n}\ne1={e1}\nc1={c1}\ne2={e2}\nc2={c2}"
    assert any(f.flag_candidate == "CTF{cm}" for f in solve_rsa_text(cm_text, matcher))

    # Hastad Broadcast (e=3, m < min(moduli))
    moduli = [1000000007 * 1000000009, 1000000021 * 1000000033, 1000000087 * 1000000093]
    m_h = int.from_bytes(b"CTF{h}", "big")
    assert m_h < min(moduli)
    c_h = [pow(m_h, 3, ni) for ni in moduli]
    h_text = "\n".join(
        ["e=3"] + [f"n{i+1}={moduli[i]}\nc{i+1}={c_h[i]}" for i in range(3)]
    )
    assert any(f.flag_candidate == "CTF{h}" for f in solve_rsa_text(h_text, matcher))

    # Pollard p-1: smooth p-1 paired with q whose (q-1) has a large prime factor (500000003)
    ps = 2 * 3 * 5 * 7 * 11 * 13 * 17 * 19 * 23
    cand = ps * 2 + 1
    while not all(cand % i for i in range(2, math.isqrt(cand) + 1)):
        cand += ps
    q_other = 1000000007
    n_p = cand * q_other
    phi_p = (cand - 1) * (q_other - 1)
    e_p = 65537
    m_p = int.from_bytes(b"CTF{p1}", "big")
    c_p = pow(m_p, e_p, n_p)
    assert any(f.flag_candidate == "CTF{p1}" for f in solve_rsa_text(f"n={n_p}\ne={e_p}\nc={c_p}", matcher))
