"""Tests for the CryptoPlugin (encodings, XOR, and RSA math)."""

from __future__ import annotations

import base64
import math
import zlib

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.plugins.crypto import (
    CryptoPlugin,
    _is_probable_prime,
    audit_aes_mistakes,
    crib_xor_prefix,
    decode_pipeline,
    detect_ecb_blocks,
    identify_hashes,
    parse_pem_rsa_pubkeys,
    solve_ecdsa_nonce_reuse,
    solve_lcg_text,
    solve_repeating_key_xor,
    solve_rsa_text,
    solve_single_byte_xor,
    solve_vigenere,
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


def test_hardened_encodings_vigenere_and_xor_crib() -> None:
    matcher = FlagMatcher(prefix="CTF")

    # base64 + zlib inflate
    b64z = base64.b64encode(zlib.compress(b"CTF{zlib_inflate_win}")).decode()
    assert any("CTF{zlib_inflate_win}" in h.flags for h in decode_pipeline(b64z, matcher))

    # rot47, atbash, reverse, affine
    rot47_s = "".join(chr(33 + ((ord(c) - 33 + 47) % 94)) for c in "CTF{rot47_win}")
    assert any("CTF{rot47_win}" in h.flags for h in decode_pipeline(rot47_s, matcher))
    assert any("CTF{rev}" in h.flags for h in decode_pipeline("}ver{FTC", matcher))

    # Affine (a=5, b=8)
    aff = "".join(
        chr(((5 * (ord(c) - 65) + 8) % 26) + 65) if "A" <= c <= "Z"
        else (chr(((5 * (ord(c) - 97) + 8) % 26) + 97) if "a" <= c <= "z" else c)
        for c in "CTF{affine}"
    )
    assert any("CTF{affine}" in h.flags for h in decode_pipeline(aff, matcher))

    # Vigenere (standard multi-sentence English ciphertext)
    vig_plain = (
        "Cryptography competitions often include classical polyalphabetic substitution ciphers "
        "where a short repeating keyword shifts each letter according to standard English frequencies. "
        "Once you estimate the key length using index of coincidence, the secret flag is CTF{vigenere_ic_win}."
    )
    vkey = "secret"
    vig_enc_chars = []
    ki = 0
    for ch in vig_plain:
        s = ord(vkey[ki % len(vkey)]) - 97
        if "a" <= ch <= "z":
            vig_enc_chars.append(chr(((ord(ch) - 97 + s) % 26) + 97))
            ki += 1
        elif "A" <= ch <= "Z":
            vig_enc_chars.append(chr(((ord(ch) - 65 + s) % 26) + 65))
            ki += 1
        else:
            vig_enc_chars.append(ch)
    vig_hits = solve_vigenere("".join(vig_enc_chars), matcher)
    assert any(f.flag_candidate == "CTF{vigenere_ic_win}" for f in vig_hits)

    # Known-prefix XOR crib (short text where frequency alone is noisy)
    xkey = b"K9!z"
    xplain = b"abcCTF{crib_ok}xyz"
    xcipher = bytes(b ^ xkey[i % len(xkey)] for i, b in enumerate(xplain))
    crib_hits = crib_xor_prefix(xcipher, "CTF", matcher)
    assert any(f.flag_candidate == "CTF{crib_ok}" for f in crib_hits)


def test_hardened_rsa_variants_pem_lcg_ecdsa_and_ecb() -> None:
    matcher = FlagMatcher(prefix="CTF")

    # 1. Prime modulus n
    p_only = 100000000000000003
    while not _is_probable_prime(p_only):
        p_only += 2
    m1 = int.from_bytes(b"CTF{p}", "big")
    c1 = pow(m1, 65537, p_only)
    assert any(f.flag_candidate == "CTF{p}" for f in solve_rsa_text(f"n={p_only}\ne=65537\nc={c1}", matcher))

    # 2. Perfect square n = p^2
    p_sq = 1000000007
    n_sq = p_sq * p_sq
    m2 = int.from_bytes(b"CTF{sq}", "big")
    c2 = pow(m2, 65537, n_sq)
    assert any(f.flag_candidate == "CTF{sq}" for f in solve_rsa_text(f"n={n_sq}\ne=65537\nc={c2}", matcher))

    # 3. Leaked dp
    p_dp, q_dp = 1000000007, 1500000001
    n_dp = p_dp * q_dp
    e_dp = 65537
    d_dp = pow(e_dp, -1, (p_dp - 1) * (q_dp - 1))
    dp = d_dp % (p_dp - 1)
    m3 = int.from_bytes(b"CTF{dp}", "big")
    c3 = pow(m3, e_dp, n_dp)
    assert any(f.flag_candidate == "CTF{dp}" for f in solve_rsa_text(f"n={n_dp}\ne={e_dp}\ndp={dp}\nc={c3}", matcher))

    # 4. Multi-prime RSA (4 small primes -> Pollard rho / trial division)
    primes = [1000003, 1000033, 1000037, 1000039]
    n_mp = 1
    phi_mp = 1
    for pr in primes:
        n_mp *= pr
        phi_mp *= pr - 1
    m4 = int.from_bytes(b"CTF{mp}", "big")
    c4 = pow(m4, 65537, n_mp)
    assert any(f.flag_candidate == "CTF{mp}" for f in solve_rsa_text(f"n={n_mp}\ne=65537\nc={c4}", matcher))

    # 5. PEM RSA public key parsing
    def _der_int(v: int) -> bytes:
        b = v.to_bytes((v.bit_length() + 8) // 8, "big")
        return b"\x02" + bytes([len(b)]) + b

    seq_body = _der_int(1 << 130 | 12345) + _der_int(65537)
    der = b"\x30" + bytes([len(seq_body)]) + seq_body
    pem = "-----BEGIN RSA PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END RSA PUBLIC KEY-----"
    parsed_pem = parse_pem_rsa_pubkeys(pem)
    assert parsed_pem == [((1 << 130) | 12345, 65537)]

    # 6. LCG recovery
    m_lcg, a_lcg, c_lcg = 2147483647, 1103515245, 12345
    xs = [987654321]
    for _ in range(6):
        xs.append((a_lcg * xs[-1] + c_lcg) % m_lcg)
    lcg_hits = solve_lcg_text("outputs = " + ", ".join(str(x) for x in xs[:-1]))
    assert lcg_hits and lcg_hits[0].data["next"] == xs[-1]

    # 7. ECDSA reused nonce
    n_ec, k_ec, d_ec, r_ec, z1_ec, z2_ec = 1000000007, 424242, 777777, 123456, 111111, 222222
    s1_ec = (pow(k_ec, -1, n_ec) * (z1_ec + r_ec * d_ec)) % n_ec
    s2_ec = (pow(k_ec, -1, n_ec) * (z2_ec + r_ec * d_ec)) % n_ec
    ec_hits = solve_ecdsa_nonce_reuse(f"n={n_ec} r={r_ec} s1={s1_ec} z1={z1_ec} s2={s2_ec} z2={z2_ec}")
    assert ec_hits and int(ec_hits[0].data["d"]) == d_ec

    # 8. AES-ECB duplicate block detection
    blk = b"A" * 16
    ecb_hex = (blk + b"B" * 16 + blk).hex()
    assert detect_ecb_blocks(ecb_hex, "test")

    # 9. Baconian, Polybius, Hash ID + Length-Extension, and AES flaws
    # Baconian for "HELLO" -> H(00111)=AABBB, E(00100)=AABAA, L(01011)=ABABB, O(01110)=ABBBA
    bac = "AABBB AABAA ABABB ABABB ABBBA"
    assert any(h.value == "HELLO" for h in decode_pipeline(bac, matcher))
    # Polybius for "HELLO" -> 23 15 31 31 34
    assert any(h.value == "HELLO" for h in decode_pipeline("23 15 31 31 34", matcher))

    h_blob = "5d41402abc4b2a76b9719d911017c592\nsig = sha256(secret + msg)"
    h_hits = identify_hashes(h_blob, "auth.py")
    assert any("Hash format identification" in f.title for f in h_hits)
    assert any("length-extension" in f.title for f in h_hits)

    aes_src = "c = AES.new(k, AES.MODE_ECB)\nc2 = AES.new(k, AES.MODE_CBC, b'\\x00'*16)\n" + ("aa" * 32 + "\n") * 2
    aes_hits = audit_aes_mistakes(aes_src, "aes.py")
    assert len(aes_hits) == 3


def test_even_rsa_cert_factors_utf16_and_mod_ciphers() -> None:
    from ctf_tool.plugins.crypto import solve_rsa_text, solve_utf16_and_mod_ciphers

    matcher = FlagMatcher(prefix="picoCTF")
    # 1. Even RSA modulus (n = 2 * prime)
    q_prime = (1 << 256) - 189
    n_even = 2 * q_prime
    e_val = 65537
    msg = int.from_bytes(b"picoCTF{ev3n_rsa}", "big")
    c_val = pow(msg, e_val, n_even)
    hits_even = solve_rsa_text(f"n = {n_even}\ne = {e_val}\nc = {c_val}", matcher, flag_prefix="picoCTF")
    assert any(f.flag_candidate == "picoCTF{ev3n_rsa}" for f in hits_even)

    # 2. Factored modulus without ciphertext formatted with flag_prefix
    hits_fac = solve_rsa_text("n = 4966306421059967\ne = 65537", matcher, flag_prefix="picoCTF")
    assert any(f.flag_candidate == "picoCTF{67867967,73176001}" for f in hits_fac)

    # 3. UTF-16-BE packed ASCII (Transformation pattern)
    packed_chars = b"picoCTF{utf16}".decode("utf-16-be")
    u_hits = solve_utf16_and_mod_ciphers(packed_chars, matcher, flag_prefix="picoCTF")
    assert any(f.flag_candidate == "picoCTF{utf16}" for f in u_hits)

    # 4. Mod-37 & Mod-41 multiplicative inverse alphabet decoding
    # "MOD_OK" -> M=12, O=14, D=3, _=36, O=14, K=10; mod-41 inverses of (idx+1)
    m41_vals = [pow(v + 1, -1, 41) for v in (12, 14, 3, 36, 14, 10)]
    m41_hits = solve_utf16_and_mod_ciphers(" ".join(str(x) for x in m41_vals), matcher, flag_prefix="picoCTF")
    assert any(f.flag_candidate == "picoCTF{MOD_OK}" for f in m41_hits)


def test_flag_hygiene_rejects_binary_and_placeholders() -> None:
    from ctf_tool.core.executor import verify_flag_candidate
    from ctf_tool.core.models import Finding

    matcher = FlagMatcher()
    # Printable ASCII matches, raw latin-1 high-byte noise is rejected
    assert matcher.find_flags_bytes(b"flag{clean_ascii_123}\x00qp{\x8f\x90\xd4abc}") == ["flag{clean_ascii_123}"]

    for bad in ("academy{...}", "academy{REDACTED}", "flag{example}", "npnqrzl{t3st_123}"):
        res = verify_flag_candidate(bad, None, Finding(plugin="test", title="t", detail="d"))
        assert res["verified"] is False


def test_vigenere_prompt_key_transposition_paired_leak_and_wav_morse(tmp_path: Path) -> None:
    import wave
    from ctf_tool.plugins.crypto import (
        solve_block_transposition,
        solve_paired_leak_files,
        solve_vigenere_with_prompt_key,
        solve_wav_morse,
    )

    matcher = FlagMatcher()

    # 1. Vigenere with key mentioned in challenge prompt
    plain_vig = "flag{vigenere_prompt_key}"
    key = "KEY"
    ct_chars = []
    ki = 0
    for ch in plain_vig:
        if "a" <= ch <= "z":
            ct_chars.append(chr((ord(ch) - 97 + ord(key[ki % len(key)].lower()) - 97) % 26 + 97))
            ki += 1
        else:
            ct_chars.append(ch)
    v_hits = solve_vigenere_with_prompt_key(
        [("msg.txt", "".join(ct_chars))],
        'Use key "KEY" to decrypt.',
        matcher,
    )
    assert any(f.flag_candidate == plain_vig for f in v_hits)

    # 2. 3-char block permutation transposition (e.g. permutation (2, 0, 1))
    plain_blk = "The flag is: flag{blk_perm}"
    while len(plain_blk) % 3 != 0:
        plain_blk += " "
    scrambled_blk = "".join(plain_blk[i + 2] + plain_blk[i] + plain_blk[i + 1] for i in range(0, len(plain_blk), 3))
    b_hits = solve_block_transposition(scrambled_blk, matcher, source="msg.txt")
    assert any(f.flag_candidate == "flag{blk_perm}" for f in b_hits)

    # 3. Paired leak correlation (usernames + passwords, >= 5 lines)
    u_txt = "alice\nbob\ntargetuser\ndave\neve\nfrank\n"
    rot_flag = _caesar_enc("academy{paired_leak_ok}", 13)
    p_txt = f"pw1\npw2\n{rot_flag}\npw4\npw5\npw6\n"
    p_hits = solve_paired_leak_files(
        [("users.txt", u_txt), ("pass.txt", p_txt)],
        "Find the password for user targetuser",
        matcher,
    )
    assert any(f.flag_candidate == "academy{paired_leak_ok}" for f in p_hits)

    # 4. Synthetic 16-bit PCM WAV Morse tone
    morse_map = {"A": ".-", "B": "-...", "C": "-.-.", "F": "..-."}
    seq = " ".join(morse_map[c] for c in "ABC")
    sr = 8000
    dot_samples = 400
    tone = (b"\x00\x20\x00\x60\x00\x20\x00\xa0") * 25  # 100 sample cycles
    samples = bytearray()
    for ch in seq:
        if ch == ".":
            samples.extend(tone * 4)  # 400 samples
            samples.extend(b"\x00\x00" * dot_samples)
        elif ch == "-":
            samples.extend(tone * 12)  # 1200 samples
            samples.extend(b"\x00\x00" * dot_samples)
        elif ch == " ":
            samples.extend(b"\x00\x00" * (dot_samples * 3))
    wav_p = tmp_path / "morse.wav"
    with wave.open(str(wav_p), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(bytes(samples))
    w_hits = solve_wav_morse(wav_p, matcher, req_prefix="academy")
    assert any(f.flag_candidate == "academy{ABC}" for f in w_hits)


def test_little_endian_rsa_and_pollard_pm1() -> None:
    matcher = FlagMatcher()
    # Small primes with smooth p-1 so Pollard p-1 + little-endian decoding triggers offline
    p_sm = 2 * (3**3) * (5**2) * 101 + 1  # Wait: test primality or pick known smooth prime
    # 2*2*3*5*7*11*13*17 + 1 = 1021021 (let's verify exact primes: 11701, 10099 -> smooth-1)
    # 11701 - 1 = 11700 = 2^2 * 3^2 * 5^2 * 13 (prime!)
    # 10099 - 1 = 10098 = 2 * 3^3 * 11 * 17 (prime!)
    p_sm, q_sm = 11701, 10099
    # Wait: use slightly larger smooth primes so bit_length fits flag{ok}: p-1 smooth B<=10000
    # Wait: product p*q must exceed int(b"flag{le_rsa}") ~ 1.5e29 -> use 64-bit smooth primes:
    # 2^60 * ... use _is_probable_prime to construct 2 smooth primes deterministically in <1ms!
    def _mk_smooth_prime(seed_exp: int) -> int:
        base = 2 * 3 * 5 * 7 * 11 * 13 * 17 * 19 * 23 * 29 * 31 * 37
        for k in range(seed_exp, seed_exp + 2000):
            cand = base * k + 1
            if _is_probable_prime(cand):
                return cand
        raise AssertionError("No smooth prime found")

    p1 = _mk_smooth_prime(100000)
    q1 = _mk_smooth_prime(200000)
    n = p1 * q1
    e = 65537
    m = int.from_bytes(b"flag{le_rsa}", "little")
    c = pow(m, e, n)
    hits = solve_rsa_text(f"n = {n}\ne = {e}\nc = {c}\n", matcher)
    assert any(f.flag_candidate == "flag{le_rsa}" for f in hits)
