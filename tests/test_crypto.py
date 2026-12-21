"""Tests for the CryptoPlugin (encodings, XOR, and RSA math)."""

from __future__ import annotations

import base64
import math

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.plugins.crypto import (
    CryptoPlugin,
    decode_pipeline,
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
