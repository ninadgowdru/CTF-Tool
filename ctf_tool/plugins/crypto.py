"""Crypto plugin: recursive encoding decoder, single-byte XOR, and textbook RSA math solver."""

from __future__ import annotations

import base64
import binascii
import difflib
import importlib.util
import itertools
import json
import math
import re
import struct
import urllib.error
import urllib.parse
import urllib.request
import wave
import zlib
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from ctf_tool.core.flag import (
    KNOWN_CTF_PREFIXES,
    FlagMatcher,
    detect_prompt_flag_prefix,
)
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin
from ctf_tool.plugins.crypto_math import (
    extract_csr_and_cert_flags,
    extract_pem_rsa_pubkeys_der,
    franklin_reiter_attack,
    solve_aes_abc_ppm,
    solve_aes_cpa_traces,
    solve_aes_gcm_text,
    solve_custom_python_ciphers,
    solve_diffie_hellman_text,
    solve_ecc_text,
    solve_kronecker_lagrange_interpolation,
    solve_lfsr_known_plaintext,
    solve_lfsr_python_and_config,
    solve_linear_aes_zero_sbox,
    solve_linear_recurrence_matrix,
    solve_mt19937_text,
    solve_nibble_base16_ciphers,
    solve_ntru_small_lattice,
    solve_pixelated_images,
    solve_python_cipher_z3,
    solve_rsa_private_key_decrypt,
    solve_smooth_composite_dlp,
    solve_substitution_cipher,
    solve_symmetric_cipher_params,
    solve_timestamped_aes,
    solve_xtraordinary_xor,
    sympy_factor_int,
)

_MORSE_MAP: dict[str, str] = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E",
    "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J",
    "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O",
    ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y",
    "--..": "Z", "-----": "0", ".----": "1", "..---": "2", "...--": "3",
    "....-": "4", ".....": "5", "-....": "6", "--...": "7", "---..": "8",
    "----.": "9", "-.-.--": "!", "..--..": "?", ".-.-.-": ".", "--..--": ",",
    "-....-": "-", "..--.-": "_", "-.--.": "(", "-.--.-": ")",
}

_COMMON_WORDS = (
    "the", "and", "flag", "is", "this", "that", "key", "secret", "pass",
    "hello", "ctf", "crypto", "you", "for", "with", "not", "are",
    "caesar", "cipher", "hidden", "message", "next", "time", "rounds", "rot13",
)

_RSA_VAR_RE = re.compile(
    r"\b(n|e|c|ct|d|p|q|dp|dq|x|s|delta)\b\s*[:=]\s*(0x[0-9a-fA-F]+|-?[0-9a-fA-F]+)",
    re.IGNORECASE,
)

_EN_FREQ = {
    "a": 0.0817, "b": 0.0149, "c": 0.0278, "d": 0.0425, "e": 0.1270,
    "f": 0.0223, "g": 0.0202, "h": 0.0609, "i": 0.0697, "j": 0.0015,
    "k": 0.0077, "l": 0.0403, "m": 0.0241, "n": 0.0675, "o": 0.0751,
    "p": 0.0193, "q": 0.0010, "r": 0.0599, "s": 0.0633, "t": 0.0906,
    "u": 0.0276, "v": 0.0098, "w": 0.0236, "x": 0.0015, "y": 0.0197,
    "z": 0.0007,
}


def _printable_ratio(text: str) -> float:
    if not text:
        return 0.0
    good = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\r\n\t")
    return good / len(text)


def _english_score(text: str) -> float:
    if not text:
        return 0.0
    ratio = _printable_ratio(text)
    if ratio < 0.85:
        return 0.0
    lower = text.lower()
    alpha = sum(1 for ch in lower if "a" <= ch <= "z" or ch == " ")
    word_hits = sum(1 for w in _COMMON_WORDS if w in lower)
    return (alpha / len(text)) + 0.15 * word_hits


def _caesar_shift(text: str, shift: int) -> str:
    out: list[str] = []
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _try_hex(s: str) -> str | None:
    cleaned = re.sub(r"[\s:]+", "", s)
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if len(cleaned) >= 4 and len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        try:
            raw = bytes.fromhex(cleaned)
            decoded = raw.decode("utf-8", errors="strict")
            if _printable_ratio(decoded) >= 0.85:
                return decoded
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def _try_base64(s: str) -> str | None:
    compact = "".join(s.split())
    if len(compact) < 4 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return None
    padded = compact + "=" * ((4 - len(compact) % 4) % 4)
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = fn(padded)
            decoded = raw.decode("utf-8", errors="strict")
            if decoded != s and _printable_ratio(decoded) >= 0.85:
                return decoded
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    return None


def _try_base32(s: str) -> str | None:
    compact = "".join(s.split()).upper()
    if len(compact) < 8 or not re.fullmatch(r"[A-Z2-7=]+", compact):
        return None
    padded = compact + "=" * ((8 - len(compact) % 8) % 8)
    try:
        raw = base64.b32decode(padded)
        decoded = raw.decode("utf-8", errors="strict")
        if decoded != s and _printable_ratio(decoded) >= 0.85:
            return decoded
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return None


def _try_binary(s: str) -> str | None:
    bits = "".join(s.split())
    if len(bits) >= 16 and len(bits) % 8 == 0 and set(bits) <= {"0", "1"}:
        raw = bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))
        try:
            decoded = raw.decode("utf-8", errors="strict")
            if _printable_ratio(decoded) >= 0.85:
                return decoded
        except UnicodeDecodeError:
            return None
    return None


def _try_morse(s: str) -> str | None:
    stripped = s.strip()
    if not stripped or not set(stripped) <= {".", "-", " ", "/", "|", "\n", "\t"}:
        return None
    if "." not in stripped and "-" not in stripped:
        return None
    words = re.split(r"\s*(?:/|\|)\s*", stripped)
    decoded_words: list[str] = []
    for word in words:
        chars = [c for c in word.split() if c]
        if not chars:
            continue
        letters = []
        for code in chars:
            if code not in _MORSE_MAP:
                return None
            letters.append(_MORSE_MAP[code])
        decoded_words.append("".join(letters))
    res = " ".join(decoded_words)
    return res if res else None


def _try_bytes_literal(s: str) -> str | None:
    stripped = s.strip()
    m = re.fullmatch(r"b?(['\"])([^\r\n]{8,})\1", stripped)
    if m:
        inner = m.group(2).strip()
        if inner and inner != stripped:
            return inner
    return None


def _try_url(s: str) -> str | None:
    if "%" not in s:
        return None
    decoded = urllib.parse.unquote(s)
    if decoded != s and _printable_ratio(decoded) >= 0.85:
        return decoded
    return None


def _try_baconian(s: str) -> str | None:
    bits = "".join(ch.upper() for ch in s if ch.upper() in ("A", "B"))
    if len(bits) < 20 or len(bits) % 5 != 0:
        return None
    if not set(s.strip().upper()) <= {"A", "B", " ", "\n", "\t"}:
        return None
    alpha = "ABCDEFGHIKLMNOPQRSTUWXYZ"  # classic 24-letter or 26-letter
    out: list[str] = []
    for i in range(0, len(bits), 5):
        idx = int(bits[i : i + 5].replace("A", "0").replace("B", "1"), 2)
        if idx < 26:
            out.append(chr(65 + idx))
        else:
            return None
    res = "".join(out)
    return res if len(res) >= 4 else None


def _try_polybius(s: str) -> str | None:
    digits = re.sub(r"[\s,-]+", "", s.strip())
    if len(digits) < 8 or len(digits) % 2 != 0 or not set(digits) <= {"1", "2", "3", "4", "5"}:
        return None
    grid = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
    out: list[str] = []
    for i in range(0, len(digits), 2):
        r, c = int(digits[i]) - 1, int(digits[i + 1]) - 1
        out.append(grid[r * 5 + c])
    return "".join(out)


def _try_base64_inflate(s: str) -> str | None:
    compact = "".join(s.split())
    if len(compact) < 8 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        return None
    padded = compact + "=" * ((4 - len(compact) % 4) % 4)
    for fn in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = fn(padded)
        except (binascii.Error, ValueError):
            continue
        for wbits in (15, -15, 31):
            try:
                out = zlib.decompress(raw, wbits).decode("utf-8", errors="strict")
                if _printable_ratio(out) >= 0.85:
                    return out
            except (zlib.error, UnicodeDecodeError):
                continue
    return None


def _try_uuencode(s: str) -> str | None:
    line = s.strip()
    if len(line) < 6 or "\n" in line:
        return None
    try:
        raw = binascii.a2b_uu(line)
        decoded = raw.decode("utf-8", errors="strict")
        if _printable_ratio(decoded) >= 0.85:
            return decoded
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return None


def _rot47(s: str) -> str:
    return "".join(
        chr(33 + ((ord(c) - 33 + 47) % 94)) if 33 <= ord(c) <= 126 else c
        for c in s
    )


def _atbash(s: str) -> str:
    out: list[str] = []
    for c in s:
        if "a" <= c <= "z":
            out.append(chr(122 - (ord(c) - 97)))
        elif "A" <= c <= "Z":
            out.append(chr(90 - (ord(c) - 65)))
        else:
            out.append(c)
    return "".join(out)


def _affine_decrypt(text: str, a: int, b: int) -> str:
    a_inv = pow(a, -1, 26)
    src = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    dst = "".join(
        chr(((a_inv * (i - b)) % 26) + 97) for i in range(26)
    ) + "".join(
        chr(((a_inv * (i - b)) % 26) + 65) for i in range(26)
    )
    return text.translate(str.maketrans(src, dst))


def _try_base85(s: str) -> str | None:
    compact = s.strip()
    if len(compact) < 5 or "\n" in compact:
        return None
    for fn in (base64.b85decode, base64.a85decode):
        try:
            raw = fn(compact)
            decoded = raw.decode("utf-8", errors="strict")
            if decoded != s and _printable_ratio(decoded) >= 0.85:
                return decoded
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    return None


def _try_decimal_ascii(s: str) -> str | None:
    parts = re.split(r"[\s,]+", s.strip())
    if len(parts) < 4 or not all(p.isdigit() for p in parts):
        return None
    nums = [int(p) for p in parts]
    if all(9 <= n <= 126 for n in nums):
        decoded = bytes(nums).decode("ascii", errors="ignore")
        if _printable_ratio(decoded) >= 0.85:
            return decoded
    return None


def _try_octal_ascii(s: str) -> str | None:
    parts = re.split(r"[\s,]+", s.strip())
    if len(parts) < 4 or not all(re.fullmatch(r"[0-7]{2,3}", p) for p in parts):
        return None
    nums = [int(p, 8) for p in parts]
    if all(9 <= n <= 126 for n in nums):
        decoded = bytes(nums).decode("ascii", errors="ignore")
        if _printable_ratio(decoded) >= 0.85:
            return decoded
    return None


def _rail_fence_decrypt(text: str, rails: int) -> str:
    n = len(text)
    if rails < 2 or rails >= n:
        return text
    pattern: list[int] = []
    rail, step = 0, 1
    for _ in range(n):
        pattern.append(rail)
        if rail == 0:
            step = 1
        elif rail == rails - 1:
            step = -1
        rail += step
    counts = [pattern.count(r) for r in range(rails)]
    slices: list[list[str]] = []
    idx = 0
    for c in counts:
        slices.append(list(text[idx : idx + c]))
        idx += c
    pos = [0] * rails
    out: list[str] = []
    for r in pattern:
        out.append(slices[r][pos[r]])
        pos[r] += 1
    return "".join(out)


@dataclass(slots=True)
class DecodeHit:
    """Decoded candidate string produced along an encoding pipeline."""

    chain: list[str]
    value: str
    flags: list[str]
    score: float


def decode_pipeline(
    initial: str,
    matcher: FlagMatcher,
    max_depth: int = 4,
    include_classical: bool = True,
) -> list[DecodeHit]:
    """Run BFS decoding over common CTF encodings, Caesar shifts, and Rail Fence."""
    hits: list[DecodeHit] = []
    seen: set[str] = {initial}
    queue: deque[tuple[str, list[str]]] = deque([(initial, [])])

    decoders = (
        ("bytes_repr", _try_bytes_literal),
        ("base64", _try_base64),
        ("base64+inflate", _try_base64_inflate),
        ("base32", _try_base32),
        ("base85", _try_base85),
        ("uuencode", _try_uuencode),
        ("hex", _try_hex),
        ("binary", _try_binary),
        ("decimal", _try_decimal_ascii),
        ("octal", _try_octal_ascii),
        ("morse", _try_morse),
        ("baconian", _try_baconian),
        ("polybius", _try_polybius),
        ("url", _try_url),
    )

    def _filter_classical_flags(text_val: str) -> list[str]:
        raw_flags = matcher.find_flags(text_val)
        if not raw_flags or matcher.prefix:
            return raw_flags
        kept: list[str] = []
        for fl in raw_flags:
            pfx, rest = fl.split("{", 1)
            inner = rest[:-1]
            p_low = pfx.lower()
            if p_low in KNOWN_CTF_PREFIXES:
                kept.append(fl)
            elif "_" in inner and any(w in inner.lower() for w in _COMMON_WORDS):
                kept.append(fl)
        return kept

    while queue:
        current, chain = queue.popleft()
        if chain:
            flags = _filter_classical_flags(current) if any(
                k in step for step in chain for k in ("rot", "caesar", "affine", "atbash", "railfence", "reverse")
            ) else matcher.find_flags(current)
            score = _english_score(current)
            if flags or score >= 0.75:
                hits.append(DecodeHit(chain=chain, value=current, flags=flags, score=score))

        if len(chain) >= max_depth:
            continue

        for name, fn in decoders:
            nxt = fn(current)
            if nxt and nxt not in seen:
                seen.add(nxt)
                queue.append((nxt, [*chain, name]))

        # Check Caesar, ROT47, Atbash, Reverse, Affine & Rail Fence on short strings
        if include_classical and len(current) <= 512:
            for label, transformed in (
                ("rot47", _rot47(current)),
                ("atbash", _atbash(current)),
                ("reverse", current[::-1]),
            ):
                if transformed not in seen:
                    flags = _filter_classical_flags(transformed)
                    score = _english_score(transformed)
                    if flags or score >= 1.05:
                        seen.add(transformed)
                        hits.append(
                            DecodeHit(chain=[*chain, label], value=transformed, flags=flags, score=score)
                        )

        if include_classical and len(current) <= 512 and any(c.isalpha() for c in current):
            for shift in range(1, 26):
                shifted = _caesar_shift(current, shift)
                if shifted not in seen:
                    flags = _filter_classical_flags(shifted)
                    score = _english_score(shifted)
                    if flags or (shift == 13 and score >= 0.85) or score >= 1.05:
                        seen.add(shifted)
                        label = "rot13" if shift == 13 else f"caesar(-{shift})"
                        hits.append(
                            DecodeHit(chain=[*chain, label], value=shifted, flags=flags, score=score)
                        )
            # If input already carries a known flag prefix with Caesar-encrypted inner body, try inner-only shifts
            m_br = re.fullmatch(r"([A-Za-z0-9_]{2,16})\{([^}\r\n]{4,128})\}", current.strip())
            if m_br and (matcher.prefix or m_br.group(1).lower() in KNOWN_CTF_PREFIXES):
                pfx_raw, inner_raw = m_br.group(1), m_br.group(2)
                if sum(1 for c in inner_raw if c.isalpha()) >= 6:
                    best_inner: tuple[float, int, str] | None = None
                    raw_bg_sc = _english_score(inner_raw)
                    for k_shift in range(1, 26):
                        dec_in = _caesar_shift(inner_raw, k_shift)
                        if dec_in.isalpha() or "_" in dec_in:
                            low_in = dec_in.lower()
                            bg_sc = sum(
                                low_in.count(bg)
                                for bg in ("th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or", "st", "to", "is", "it", "ca", "cr", "ro", "ss")
                            ) * 2.0 + sum(low_in.count(w) for w in _COMMON_WORDS) * 3.0
                            if best_inner is None or bg_sc > best_inner[0]:
                                best_inner = (bg_sc, k_shift, dec_in)
                    if best_inner and best_inner[0] >= max(6.0, raw_bg_sc * 2.0):
                        wrapped_in = f"{pfx_raw}{{{best_inner[2]}}}"
                        if wrapped_in not in seen:
                            seen.add(wrapped_in)
                            hits.append(
                                DecodeHit(
                                    chain=[*chain, f"caesar_inner(-{best_inner[1]})"],
                                    value=wrapped_in,
                                    flags=matcher.find_flags(wrapped_in),
                                    score=2.5 + best_inner[0] * 0.1,
                                )
                            )
            alpha_count = sum(1 for c in current if c.isalpha())
            if 6 <= len(current) <= 200 and alpha_count / max(1, len(current)) >= 0.6 and (" " in current or "{" in current):
                for a_coef in (3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
                    for b_coef in range(26):
                        aff = _affine_decrypt(current, a_coef, b_coef)
                        if aff in seen:
                            continue
                        flags = _filter_classical_flags(aff)
                        score = _english_score(aff)
                        if flags or score >= 1.15:
                            seen.add(aff)
                            hits.append(
                                DecodeHit(chain=[*chain, f"affine(a={a_coef},b={b_coef})"], value=aff, flags=flags, score=score)
                            )
            for rails in range(2, min(8, len(current))):
                rf = _rail_fence_decrypt(current, rails)
                if rf in seen:
                    continue
                flags = _filter_classical_flags(rf)
                score = _english_score(rf)
                has_phrase = bool(re.search(r"flag\s+is\s*:\s*[A-Za-z0-9_]{4,}", rf, re.I))
                if flags or score >= 1.05 or has_phrase:
                    seen.add(rf)
                    hits.append(
                        DecodeHit(chain=[*chain, f"railfence({rails})"], value=rf, flags=flags, score=score + (0.6 if has_phrase else 0.0))
                    )

    def _hit_rank(h: DecodeHit) -> tuple[bool, bool, bool, bool, float]:
        known = any(fl.split("{", 1)[0].lower() in KNOWN_CTF_PREFIXES for fl in h.flags)
        has_flag_phrase = bool(re.search(r"flag\s+is\s*:\s*[A-Za-z0-9_]{4,}", h.value, re.I))
        not_affine = not any("affine" in s for s in h.chain)
        return (bool(h.flags), known, not_affine, has_flag_phrase, h.score)

    hits.sort(key=_hit_rank, reverse=True)
    return hits[:15]


def _int_to_text(m: int) -> str | None:
    if m <= 0:
        return None
    length = (m.bit_length() + 7) // 8
    raw = m.to_bytes(length, "big")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="ignore")
    if _printable_ratio(text) >= 0.8:
        return text
    return None


def _integer_nth_root(val: int, n: int) -> tuple[int, bool]:
    if val < 0:
        raise ValueError("val must be non-negative")
    if val == 0:
        return 0, True
    low, high = 0, 1 << ((val.bit_length() + n - 1) // n + 1)
    while low < high:
        mid = (low + high) // 2
        if pow(mid, n) < val:
            low = mid + 1
        else:
            high = mid
    return low, pow(low, n) == val


def _fermat_factor(n: int, max_steps: int = 50_000) -> tuple[int, int] | None:
    if n % 2 == 0:
        return 2, n // 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and q > 1:
                return p, q
        a += 1
    return None


def _wiener_attack(e: int, n: int) -> int | None:
    """Recover small private exponent d via continued fraction convergents of e/n."""
    # Expand e/n into continued fraction coefficients
    num, den = e, n
    cf: list[int] = []
    while den:
        q, r = divmod(num, den)
        cf.append(q)
        num, den = den, r

    k_prev, k_curr = 0, 1
    d_prev, d_curr = 1, 0
    for q in cf:
        k_next = q * k_curr + k_prev
        d_next = q * d_curr + d_prev
        k_prev, k_curr = k_curr, k_next
        d_prev, d_curr = d_curr, d_next
        if k_curr == 0 or d_curr <= 0:
            continue
        if (e * d_curr - 1) % k_curr != 0:
            continue
        phi = (e * d_curr - 1) // k_curr
        s = n - phi + 1
        discr = s * s - 4 * n
        if discr >= 0:
            root = math.isqrt(discr)
            if root * root == discr and (s + root) % 2 == 0:
                return d_curr
    return None


def _parse_int(token: str, *, force_hex: bool = False) -> int:
    tok = token.strip()
    if tok.lower().startswith(("0x", "-0x")):
        return int(tok, 16)
    if force_hex or re.search(r"[a-fA-F]", tok):
        return int(tok, 16)
    return int(tok, 10)


def _sieve_primes_up_to(limit: int) -> list[int]:
    if limit < 2:
        return []
    sieve = bytearray(b"\x01") * (limit + 1)
    sieve[0] = sieve[1] = 0
    for i in range(2, math.isqrt(limit) + 1):
        if sieve[i]:
            sieve[i * i : limit + 1 : i] = b"\x00" * ((limit - i * i) // i + 1)
    return [i for i, v in enumerate(sieve) if v]


def _pollard_p_minus_1(n: int, bound: int = 140_000) -> tuple[int, int] | None:
    """Fast prime-power Pollard p-1 up to B1=140,000 (handles B-smooth primes cleanly)."""
    if n <= 3 or n % 2 == 0:
        return None
    primes = _sieve_primes_up_to(bound)
    a = 2
    for idx, p in enumerate(primes):
        q = p
        while q * p <= bound:
            q *= p
        a = pow(a, q, n)
        if idx % 200 == 199 or idx == len(primes) - 1:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return g, n // g
            if g == n:
                # Re-run stage with smaller bound to separate simultaneous factors
                if bound > 10_000:
                    return _pollard_p_minus_1(n, bound=bound // 4)
                return None
    return None


def _factor_smooth_pm1_all(n: int, bound: int = 140_000) -> list[int] | None:
    """Recursively factor n completely using Pollard p-1 + small trial division."""
    rem = n
    factors: list[int] = []
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31):
        while rem % p == 0:
            factors.append(p)
            rem //= p
    stack = [rem] if rem > 1 else []
    while stack:
        cur = stack.pop()
        if cur <= 1:
            continue
        if _is_probable_prime(cur):
            factors.append(cur)
            continue
        res = _pollard_p_minus_1(cur, bound=bound)
        if res is None:
            return None
        stack.append(res[0])
        stack.append(res[1])
    return sorted(factors) if len(factors) >= 2 else None


def _cluster_prime_factor(n: int, max_delta: int = 650_000) -> list[int] | None:
    """Factor RSA moduli built from k clustered primes close to floor(N^(1/k))."""
    if n <= 15 or n.bit_length() > 1024:
        return None
    lim = min(max_delta, 40_000) if n.bit_length() > 520 else max_delta
    rem = n
    factors: list[int] = []
    for k in range(2, 7):
        if _is_probable_prime(rem):
            break
        rt, exact = _integer_nth_root(rem, k)
        if exact:
            factors.extend([rt] * k)
            rem = 1
            break
        start = max(3, (rt - lim) | 1)
        end = rt + lim
        step_hits = 0
        for cand in range(start, end + 1, 2):
            if rem % cand == 0:
                while rem % cand == 0:
                    factors.append(cand)
                    rem //= cand
                step_hits += 1
                if rem == 1 or _is_probable_prime(rem):
                    break
        if step_hits > 0:
            if rem > 1 and _is_probable_prime(rem):
                factors.append(rem)
                rem = 1
            if rem == 1 and len(factors) >= 2:
                return sorted(factors)
            return None
    return None


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, y, x = _egcd(b % a, a)
    return g, x - (b // a) * y, y


def _hastad_broadcast(moduli: list[int], ciphers: list[int], e: int) -> int | None:
    if e < 2 or len(moduli) < e or len(ciphers) < e:
        return None
    mods = moduli[:e]
    cts = ciphers[:e]
    total_m = 1
    for n_i in mods:
        total_m *= n_i
    acc = 0
    for n_i, c_i in zip(mods, cts):
        m_i = total_m // n_i
        if math.gcd(m_i, n_i) != 1:
            return None
        inv = pow(m_i, -1, n_i)
        acc = (acc + c_i * m_i * inv) % total_m
    root, exact = _integer_nth_root(acc, e)
    return root if exact else None


def _is_probable_prime(n: int) -> bool:
    """Deterministic/strong Miller-Rabin primality test."""
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in small:
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _tonelli_shanks(a: int, p: int) -> int | None:
    """Compute square root of a mod prime p if it exists."""
    a %= p
    if a == 0:
        return 0
    if p == 2:
        return a
    if pow(a, (p - 1) // 2, p) != 1:
        return None
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)
    q = p - 1
    s = 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m = s
    c = pow(z, q, p)
    t = pow(a, q, p)
    r = pow(a, (q + 1) // 2, p)
    while t != 1:
        t2i = t
        i = 0
        for idx in range(1, m):
            t2i = (t2i * t2i) % p
            if t2i == 1:
                i = idx
                break
        if i == 0:
            return None
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p
    return r


def _all_mod_pow2_roots(c: int, p: int, e: int) -> list[int]:
    """Recursively find roots of x^e == c (mod prime p) when e is a power of 2."""
    if e == 1:
        return [c % p]
    if e % 2 != 0:
        return []
    rt = _tonelli_shanks(c, p)
    if rt is None:
        return []
    out: list[int] = []
    for cand in (rt, p - rt):
        out.extend(_all_mod_pow2_roots(cand, p, e // 2))
    return out


def _pollard_rho(n: int, max_time_s: float = 1.0) -> int | None:
    """Time-bounded Brent batched Pollard rho to find a non-trivial factor quickly."""
    import random as _rand
    import time as _tm

    if n % 2 == 0:
        return 2
    t_end = _tm.perf_counter() + max_time_s
    rng = _rand.Random(42)
    while _tm.perf_counter() < t_end:
        y = rng.randrange(1, n)
        c = rng.randrange(1, n)
        m = 128
        g, r, q = 1, 1, 1
        while g == 1 and _tm.perf_counter() < t_end:
            x = y
            for _ in range(r):
                y = (y * y + c) % n
            k = 0
            while k < r and g == 1 and _tm.perf_counter() < t_end:
                ys = y
                for _ in range(min(m, r - k)):
                    y = (y * y + c) % n
                    q = (q * abs(x - y)) % n
                g = math.gcd(q, n)
                k += m
            r <<= 1
        if g == n:
            while True:
                ys = (ys * ys + c) % n
                g = math.gcd(abs(x - ys), n)
                if g > 1:
                    break
        if 1 < g < n:
            return g
    return None


def _factor_multi_small(n: int, trial_limit: int = 100_000) -> list[int] | None:
    """Factor n completely using small trial division + time-bounded Brent Pollard rho."""
    rem = n
    factors: list[int] = []
    while rem % 2 == 0:
        factors.append(2)
        rem //= 2
    f = 3
    while f * f <= rem and f <= trial_limit:
        while rem % f == 0:
            factors.append(f)
            rem //= f
        f += 2
    if rem == 1:
        return factors
    if _is_probable_prime(rem):
        factors.append(rem)
        return factors
    # Time-bounded recursive split
    stack = [rem]
    steps_budget = 6
    while stack and steps_budget > 0:
        steps_budget -= 1
        cur = stack.pop()
        if cur == 1:
            continue
        if _is_probable_prime(cur):
            factors.append(cur)
            continue
        sym_facs = sympy_factor_int(cur)
        if sym_facs:
            factors.extend(sym_facs)
            continue
        d = _pollard_rho(cur, max_time_s=0.45)
        if d is None:
            return None
        stack.append(d)
        stack.append(cur // d)
    if stack:
        return None
    return factors


def _phi_from_factors(factors: list[int]) -> int:
    counts: dict[int, int] = {}
    for p in factors:
        counts[p] = counts.get(p, 0) + 1
    phi = 1
    for p, exp in counts.items():
        phi *= (p - 1) * (p ** (exp - 1))
    return phi


def parse_pem_rsa_pubkeys(text: str) -> list[tuple[int, int]]:
    """Extract (n, e) pairs from PEM PKCS#1, SubjectPublicKeyInfo, or X.509 CERTIFICATE blocks."""
    keys = extract_pem_rsa_pubkeys_der(text)
    if keys or importlib.util.find_spec("Crypto") is None:
        return keys
    pem_re = re.compile(
        r"-----BEGIN (?:(?:RSA )?PUBLIC KEY|CERTIFICATE)-----(.*?)-----END (?:(?:RSA )?PUBLIC KEY|CERTIFICATE)-----",
        re.DOTALL,
    )
    from Crypto.PublicKey import RSA

    for m in pem_re.finditer(text):
        try:
            k_obj = RSA.import_key(m.group(0))
            if getattr(k_obj, "n", None) and getattr(k_obj, "e", None):
                pair = (int(k_obj.n), int(k_obj.e))
                if pair not in keys:
                    keys.append(pair)
        except Exception:
            pass
    return keys


def _decrypt_pow2_composite(c: int, p: int, q: int, e: int) -> list[int]:
    """Decrypt x^e == c (mod p*q) when e is a small power of 2 (e.g., e=2,4,8,16)."""
    if e < 2 or e > 64 or (e & (e - 1)) != 0:
        return []
    roots_p = _all_mod_pow2_roots(c, p, e)
    roots_q = _all_mod_pow2_roots(c, q, e)
    if not roots_p or not roots_q:
        return []
    inv_p = pow(p, -1, q)
    pq = p * q
    out: list[int] = []
    for a in roots_p:
        for b in roots_q:
            x = (a + p * (((b - a) * inv_p) % q)) % pq
            out.append(x)
            if len(out) >= 256:
                return out
    return out


def solve_rsa_text(
    text: str,
    matcher: FlagMatcher,
    allow_network: bool = False,
    flag_prefix: str | None = None,
) -> list[Finding]:
    """Attempt comprehensive RSA/Rabin/DLP attacks on parsed parameters and PEM keys."""
    # Detect whether assignments represent bare lowercase/uppercase hex integers (e.g., digits(16) or :x)
    raw_pairs: list[tuple[str, str]] = []
    for match in _RSA_VAR_RE.finditer(text):
        key = match.group(1).lower()
        if key == "ct":
            key = "c"
        raw_pairs.append((key, match.group(2).strip()))

    numbered_re = re.compile(r"\b([nec]|ct)(\d+)\b\s*[:=]\s*(0x[0-9a-fA-F]+|[0-9a-fA-F]+)", re.IGNORECASE)
    for match in numbered_re.finditer(text):
        key = match.group(1).lower()
        if key == "ct":
            key = "c"
        raw_pairs.append((key, match.group(3).strip()))

    verbose_re = re.compile(
        r"\b(?:(modulus)|(public\s+exponent)|(ciphertext))\b\s*(?:\([nec]\))?\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)",
        re.IGNORECASE,
    )
    for match in verbose_re.finditer(text):
        k = "n" if match.group(1) else ("e" if match.group(2) else "c")
        raw_pairs.append((k, match.group(4).strip()))

    force_hex = (
        ".digits(16)" in text
        or ":x}" in text
        or any(
            len(v) >= 12 and not v.lower().startswith(("0x", "-0x")) and bool(re.search(r"[a-fA-F]", v))
            for k, v in raw_pairs
            if k in {"n", "c", "x", "p", "q", "d"}
        )
    )

    vars_found: dict[str, list[int]] = {}
    for key, raw_tok in raw_pairs:
        if key in {"e", "delta"} and not raw_tok.lower().startswith(("0x", "-0x")) and not re.search(r"[a-fA-F]", raw_tok):
            val = int(raw_tok, 10)
        else:
            val = _parse_int(raw_tok, force_hex=force_hex and not raw_tok.startswith("-"))
        if val not in vars_found.get(key, []):
            vars_found.setdefault(key, []).append(val)

    for pem_n, pem_e in parse_pem_rsa_pubkeys(text):
        vars_found.setdefault("n", []).append(pem_n)
        vars_found.setdefault("e", []).append(pem_e)

    # Also detect unlabeled multi-line integer dumps from output.txt + chall.py (e.g., Related Messages: c1 c2 \n delta \n N)
    if "c" not in vars_found and "n" not in vars_found:
        big_lines: list[int] = []
        small_lines: list[int] = []
        for ln in text.splitlines():
            ls = ln.strip()
            if re.fullmatch(r"-?\d+(?:\s+-?\d+)*", ls):
                for tok in ls.split():
                    iv = int(tok, 10)
                    if abs(iv) > (1 << 64):
                        big_lines.append(iv)
                    elif abs(iv) <= 10_000_000:
                        small_lines.append(iv)
        if len(big_lines) >= 3:
            # Largest is typically modulus N; preceding big ints are ciphertexts c1, c2
            n_cand = max(big_lines)
            cts_cand = [v for v in big_lines if v != n_cand]
            vars_found.setdefault("n", []).append(n_cand)
            for cv in cts_cand:
                vars_found.setdefault("c", []).append(cv)
            for sv in small_lines:
                vars_found.setdefault("delta", []).append(sv)
    elif "delta" not in vars_found and len(vars_found.get("c", [])) >= 2:
        for ln in text.splitlines():
            ls = ln.strip()
            if re.fullmatch(r"-[1-9]\d{0,5}|[1-9]\d{0,5}", ls):
                vars_found.setdefault("delta", []).append(int(ls))

    findings: list[Finding] = []
    if "c" not in vars_found:
        if "n" in vars_found:
            n_only = vars_found["n"][0]
            p_f: int | None = None
            if n_only > 2 and n_only % 2 == 0:
                p_f = 2
            elif 16 <= n_only.bit_length() <= 140:
                sym = sympy_factor_int(n_only)
                p_f = sym[0] if sym else _pollard_rho(n_only, max_time_s=0.6)
            if p_f and n_only % p_f == 0:
                q_f = n_only // p_f
                lo, hi = sorted((p_f, q_f))
                pair_str = f"{lo},{hi}"
                wrapped = f"{flag_prefix}{{{pair_str}}}" if flag_prefix else pair_str
                cand = matcher.find_flags(wrapped) or matcher.find_flags(pair_str)
                findings.append(
                    Finding(
                        plugin="crypto",
                        title="RSA modulus factored without ciphertext",
                        detail=f"n={n_only} -> p={lo}, q={hi}",
                        confidence="high",
                        flag_candidate=cand[0] if cand else None,
                        data={"n": str(n_only), "p": str(lo), "q": str(hi)},
                    )
                )
        return findings

    es = vars_found.get("e", [])
    cs = vars_found["c"]
    ns = vars_found.get("n", [])
    c = cs[0]
    n = ns[0] if ns else None

    def record_plaintext(method: str, m: int) -> bool:
        decoded = _int_to_text(m)
        if decoded:
            flags = matcher.find_flags(decoded) or FlagMatcher().find_flags(decoded)
            if not flags:
                rev_decoded = decoded[::-1].strip()
                flags = matcher.find_flags(rev_decoded) or FlagMatcher().find_flags(rev_decoded)
                if flags:
                    decoded = rev_decoded
                    method = f"{method}, reversed"
            findings.append(
                Finding(
                    plugin="crypto",
                    title=f"RSA decrypted ({method})",
                    detail=f"Plaintext: {decoded}",
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                    data={"method": method},
                )
            )
            return bool(flags)
        return False

    # 0. Direct d given
    if "d" in vars_found and n and n > 1:
        if record_plaintext("given private exponent d", pow(c, vars_found["d"][0], n)):
            return findings

    # 0b. Sum-of-primes quadratic solver (x = p + q or s = p + q with n = p*q)
    if n and n > 1 and ("x" in vars_found or "s" in vars_found):
        sum_pq = (vars_found.get("x") or vars_found.get("s") or [0])[0]
        discr = sum_pq * sum_pq - 4 * n
        if discr >= 0:
            sq_d = math.isqrt(discr)
            if sq_d * sq_d == discr and (sum_pq + sq_d) % 2 == 0:
                p_val = (sum_pq - sq_d) // 2
                q_val = (sum_pq + sq_d) // 2
                if p_val > 1 and q_val > 1 and p_val * q_val == n:
                    e_use = es[0] if es else 65537
                    phi = (p_val - 1) * (q_val - 1)
                    if math.gcd(e_use, phi) == 1:
                        d_val = pow(e_use, -1, phi)
                        if record_plaintext("Sum-of-primes quadratic (p+q)", pow(c, d_val, n)):
                            return findings

    # Check Smooth Composite DLP (e.g., NSA Backdoor: c = pow(g, FLAG, n) with smooth p-1, q-1)
    if n and n > 1 and (not es or "pow(" in text):
        dlp_bases: list[int] = []
        for m_pw in re.finditer(r"\bpow\(\s*(\d+)\s*,\s*[A-Za-z_]\w*\s*,\s*n\s*\)", text):
            bv = int(m_pw.group(1))
            if bv > 1 and bv not in dlp_bases:
                dlp_bases.append(bv)
        if not es and not dlp_bases:
            dlp_bases = [2, 3, 5]
        if dlp_bases:
            pm1_facs = _factor_smooth_pm1_all(n)
            if pm1_facs and len(set(pm1_facs)) == len(pm1_facs):
                for g_dlp in dlp_bases:
                    m_dlp = solve_smooth_composite_dlp(g_dlp, c, pm1_facs)
                    if m_dlp and record_plaintext(f"Pollard p-1 + Pohlig-Hellman DLP (g={g_dlp})", m_dlp):
                        return findings

    if not es:
        if n and n > 1:
            e = 65537
        else:
            return findings
    else:
        e = es[0]

    # 1. Known factors p, q (handles standard RSA, CRT dp/dq, and Rabin e=2)
    if "p" in vars_found and "q" in vars_found:
        p, q = vars_found["p"][0], vars_found["q"][0]
        n_calc = p * q
        if "dp" in vars_found and "dq" in vars_found:
            dp, dq = vars_found["dp"][0], vars_found["dq"][0]
            mp = pow(c, dp, p)
            mq = pow(c, dq, q)
            m_crt = ((((mp - mq) * pow(q, -1, p)) % p) * q + mq) % n_calc
            if record_plaintext("given p, q, dp, dq", m_crt):
                return findings
        if e >= 2 and (e & (e - 1)) == 0 and e <= 64 and math.gcd(e, (p - 1) * (q - 1)) != 1:
            for cand_m in _decrypt_pow2_composite(c, p, q, e):
                if record_plaintext(f"composite Tonelli-Shanks + CRT (e={e})", cand_m):
                    return findings
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            if record_plaintext("given p and q", pow(c, d, n_calc)):
                return findings

    if n is None or n <= 1:
        return findings

    # 2. Leaked dp (d mod p-1) attack
    if "dp" in vars_found and 1 < e <= 200_000:
        dp = vars_found["dp"][0]
        for i in range(1, e):
            if (dp * e - 1) % i == 0:
                p_cand = ((dp * e - 1) // i) + 1
                if p_cand > 1 and n % p_cand == 0:
                    q_cand = n // p_cand
                    phi = (p_cand - 1) * (q_cand - 1)
                    if math.gcd(e, phi) == 1:
                        d = pow(e, -1, phi)
                        if record_plaintext("leaked dp attack", pow(c, d, n)):
                            return findings
                    break

    # 3. Prime modulus n (or power-of-2 e mod prime n)
    if _is_probable_prime(n):
        if math.gcd(e, n - 1) == 1:
            d = pow(e, -1, n - 1)
            if record_plaintext("prime modulus n (phi=n-1)", pow(c, d, n)):
                return findings
        elif e >= 2 and (e & (e - 1)) == 0:
            for cand_m in _all_mod_pow2_roots(c, n, e):
                if record_plaintext(f"prime modulus Tonelli-Shanks (e={e})", cand_m):
                    return findings

    # 4. Perfect square n = p^2 or even modulus n = 2*q
    if n > 2 and n % 2 == 0:
        q_even = n // 2
        phi_even = q_even - 1
        if math.gcd(e, phi_even) == 1:
            d_even = pow(e, -1, phi_even)
            m_q = pow(c, d_even, q_even)
            for cand_m in (m_q, m_q + q_even):
                if cand_m < n and record_plaintext("even RSA modulus n=2*q", cand_m):
                    return findings

    sq = math.isqrt(n)
    if sq * sq == n:
        phi = sq * (sq - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            if record_plaintext("perfect-square modulus n=p^2", pow(c, d, n)):
                return findings

    # 5. Common Modulus Attack (same n, two coprime exponents)
    if len(es) >= 2 and len(cs) >= 2 and (len(ns) == 1 or (len(ns) >= 2 and ns[0] == ns[1])):
        g, a, b = _egcd(es[0], es[1])
        if g == 1:
            try:
                m_cm = (pow(cs[0], a, n) * pow(cs[1], b, n)) % n
                if record_plaintext("Common Modulus attack", m_cm):
                    return findings
            except ValueError:
                pass

    # 5b. Franklin-Reiter Related Message Attack (c1, c2 sharing modulus n, small e, known m1 - m2 = delta)
    if len(cs) >= 2 and 2 <= e <= 257 and (len(ns) == 1 or (len(ns) >= 2 and ns[0] == ns[1])):
        deltas = list(vars_found.get("delta", []))
        for dv in deltas[:4]:
            for d_try in (dv, -dv):
                if d_try == 0:
                    continue
                m_fr = franklin_reiter_attack(n, e, cs[0], cs[1], d_try)
                if m_fr is not None:
                    if record_plaintext(f"Franklin-Reiter related messages (delta={d_try})", m_fr) or record_plaintext(
                        f"Franklin-Reiter related messages (delta={d_try})", (m_fr + d_try) % n
                    ):
                        return findings

    # 6. Hastad's Broadcast Attack (all distinct modulus groups for small e)
    if 2 <= e <= 11 and len(ns) >= e and len(cs) >= e:
        if len(set(ns[:e])) == e:
            m_hastad = _hastad_broadcast(ns, cs, e)
            if m_hastad is not None and record_plaintext(f"Hastad broadcast (e={e})", m_hastad):
                return findings
        # Also test groups matching repeated ciphertext values or adjacent windows
        pairs_by_c: dict[int, list[int]] = {}
        for ni, ci in zip(ns, cs):
            if ni not in pairs_by_c.setdefault(ci, []):
                pairs_by_c[ci].append(ni)

    # 7. Small e root (c + k*n) across ALL parsed ciphertexts until a flag is found
    if 1 < e <= 17:
        for idx_c, c_cur in enumerate(cs[:25]):
            n_cur = ns[idx_c] if idx_c < len(ns) else n
            k_lim = (200 if len(cs) > 1 else 10000) if e <= 3 else 50
            for k in range(0, k_lim):
                root, exact = _integer_nth_root(c_cur + k * n_cur, e)
                if exact and record_plaintext(f"small e={e} root (entry {idx_c}, k={k})", root):
                    return findings

    # 8. Shared prime across multiple moduli (handles pairwise single AND sequential multi-layer RSA!)
    if len(ns) >= 2:
        factors_by_mod: dict[int, tuple[int, int]] = {}
        for i in range(len(ns)):
            if ns[i] in factors_by_mod:
                continue
            for j in range(len(ns)):
                if i == j or ns[i] == ns[j]:
                    continue
                g = math.gcd(ns[i], ns[j])
                if 1 < g < ns[i]:
                    factors_by_mod[ns[i]] = (g, ns[i] // g)
                    break
        # Try sequential reverse/forward layered decryption when every distinct modulus factored
        distinct_ns = list(dict.fromkeys(ns))
        if len(distinct_ns) >= 2 and all(mn in factors_by_mod for mn in distinct_ns):
            ds_map: dict[int, int] = {}
            for mn in distinct_ns:
                p_m, q_m = factors_by_mod[mn]
                phi_m = (p_m - 1) * (q_m - 1)
                if math.gcd(e, phi_m) == 1:
                    ds_map[mn] = pow(e, -1, phi_m)
            if len(ds_map) == len(distinct_ns):
                for order_name, seq_mods in (("reverse", list(reversed(distinct_ns))), ("forward", distinct_ns)):
                    cur_m = c
                    for mn in seq_mods:
                        cur_m = pow(cur_m, ds_map[mn], mn)
                    if record_plaintext(f"sequential common-GCD RSA ({order_name}, {len(seq_mods)} layers)", cur_m):
                        return findings
        for i, mn in enumerate(ns):
            if mn in factors_by_mod:
                p_m, q_m = factors_by_mod[mn]
                phi_m = (p_m - 1) * (q_m - 1)
                if math.gcd(e, phi_m) == 1:
                    d_m = pow(e, -1, phi_m)
                    c_i = cs[i] if i < len(cs) else c
                    if record_plaintext("common GCD across moduli", pow(c_i, d_m, mn)):
                        return findings

    # 9. Wiener's attack for small d
    d_wiener = _wiener_attack(e, n)
    if d_wiener is not None and record_plaintext("Wiener small-d attack", pow(c, d_wiener, n)):
        return findings

    # 10. Fermat factorization for close primes & Cluster k-prime root proximity
    if n.bit_length() <= 4096:
        factors = _fermat_factor(n)
        if factors:
            p, q = factors
            if e >= 2 and (e & (e - 1)) == 0 and e <= 64 and math.gcd(e, (p - 1) * (q - 1)) != 1:
                for cand_m in _decrypt_pow2_composite(c, p, q, e):
                    if record_plaintext(f"Fermat + Tonelli-Shanks (e={e})", cand_m):
                        return findings
            phi = (p - 1) * (q - 1)
            if math.gcd(e, phi) == 1:
                d = pow(e, -1, phi)
                if record_plaintext("Fermat close-primes factorization", pow(c, d, n)):
                    return findings

    cluster_facs = _cluster_prime_factor(n)
    if cluster_facs and len(cluster_facs) >= 2:
        phi = _phi_from_factors(cluster_facs)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            if record_plaintext(f"Cluster k-prime factorization ({len(cluster_facs)} primes)", pow(c, d, n)):
                return findings

    # 11. Pollard's p-1 (up to B1=140,000, recursive for multi-prime smooth RSA)
    if n.bit_length() <= 4096:
        pm1_facs = _factor_smooth_pm1_all(n)
        if pm1_facs and len(pm1_facs) >= 2:
            phi = _phi_from_factors(pm1_facs)
            if math.gcd(e, phi) == 1:
                d = pow(e, -1, phi)
                if record_plaintext("Pollard p-1 smooth-factor attack", pow(c, d, n)):
                    return findings

    # 12. Trial division + Brent Pollard rho (handles multi-prime RSA & medium factors)
    if n.bit_length() <= 4096:
        m_factors = _factor_multi_small(n)
        if m_factors and len(m_factors) >= 2:
            if len(m_factors) == 2 and e >= 2 and (e & (e - 1)) == 0 and e <= 64 and math.gcd(e, (m_factors[0] - 1) * (m_factors[1] - 1)) != 1:
                for cand_m in _decrypt_pow2_composite(c, m_factors[0], m_factors[1], e):
                    if record_plaintext(f"Pollard rho + Tonelli-Shanks (e={e})", cand_m):
                        return findings
            phi = _phi_from_factors(m_factors)
            if math.gcd(e, phi) == 1:
                d = pow(e, -1, phi)
                if record_plaintext(f"multi-factor/Pollard-rho ({len(m_factors)} primes)", pow(c, d, n)):
                    return findings

    # 13. Optional FactorDB lookup when allow_network=True
    if allow_network and n.bit_length() <= 4096:
        try:
            req = urllib.request.Request(
                f"https://factordb.com/api?query={n}",
                headers={"User-Agent": "ctf-tool/0.2"},
            )
            with urllib.request.urlopen(req, timeout=6) as resp:  # noqa: S310
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if data.get("status") == "FF" and isinstance(data.get("factors"), list):
                fdb_factors: list[int] = []
                for f_val, mult in data["factors"]:
                    fdb_factors.extend([int(f_val)] * int(mult))
                if len(fdb_factors) >= 2:
                    phi = _phi_from_factors(fdb_factors)
                    if math.gcd(e, phi) == 1:
                        d = pow(e, -1, phi)
                        if record_plaintext("FactorDB lookup", pow(c, d, n)):
                            return findings
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ValueError, OSError):
            pass

    return findings


def solve_single_byte_xor(data: bytes, matcher: FlagMatcher) -> list[Finding]:
    """Try single-byte XOR keys (1..255) on short binary payloads."""
    if not data or len(data) > 16_384:
        return []
    best: list[tuple[float, int, str, list[str]]] = []
    for key in range(1, 256):
        xored = bytes(b ^ key for b in data)
        try:
            text = xored.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            continue
        flags = matcher.find_flags(text)
        score = _english_score(text)
        if flags or score >= 0.85:
            best.append((score + (10.0 if flags else 0.0), key, text, flags))
    best.sort(key=lambda item: item[0], reverse=True)
    findings: list[Finding] = []
    for _, key, text, flags in best[:3]:
        preview = text.strip().replace("\n", " ")[:180]
        findings.append(
            Finding(
                plugin="crypto",
                title=f"Single-byte XOR candidate (key=0x{key:02x})",
                detail=preview,
                confidence="high" if flags else "medium",
                flag_candidate=flags[0] if flags else None,
                data={"xor_key": key},
            )
        )
    return findings


def solve_repeating_key_xor(data: bytes, matcher: FlagMatcher) -> list[Finding]:
    """Recover repeating-key XOR plaintexts via Index of Coincidence and column frequency."""
    if len(data) < 20 or len(data) > 16_384:
        return []

    max_k = min(24, len(data) // 3)
    if max_k < 2:
        return []

    # Rank candidate key lengths by normalized Hamming distance (lower is better)
    scored_lengths: list[tuple[float, int]] = []
    for k in range(2, max_k + 1):
        blocks = min(6, len(data) // k - 1)
        if blocks >= 1:
            dist = 0
            for b_idx in range(blocks):
                a = data[b_idx * k : (b_idx + 1) * k]
                b = data[(b_idx + 1) * k : (b_idx + 2) * k]
                dist += sum((x ^ y).bit_count() for x, y in zip(a, b))
            scored_lengths.append((dist / (blocks * k), k))
        else:
            matches = sum(1 for i in range(len(data) - k) if data[i] == data[i + k])
            scored_lengths.append((8.0 - 8.0 * (matches / (len(data) - k)), k))
    scored_lengths.sort()

    findings: list[Finding] = []
    for _, key_len in scored_lengths[:6]:
        key_bytes = bytearray()
        valid = True
        for col in range(key_len):
            col_bytes = data[col::key_len]
            best_b = -1
            best_col_score = -1.0
            for cand in range(256):
                decoded = bytes(b ^ cand for b in col_bytes)
                if any(b < 9 or (14 <= b < 32) or b >= 127 for b in decoded):
                    continue
                col_score = sum(
                    1.0 if ((97 <= b <= 122) or b == 32)
                    else (0.45 if (65 <= b <= 90) or (48 <= b <= 57) else 0.15)
                    for b in decoded
                ) / len(decoded)
                if col_score > best_col_score:
                    best_col_score = col_score
                    best_b = cand
            if best_b == -1:
                valid = False
                break
            key_bytes.append(best_b)
        if not valid:
            continue
        plain_bytes = bytes(b ^ key_bytes[i % key_len] for i, b in enumerate(data))
        try:
            plain = plain_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            continue
        flags = matcher.find_flags(plain)
        score = _english_score(plain)
        if flags or score >= 0.85:
            findings.append(
                Finding(
                    plugin="crypto",
                    title=f"Repeating-key XOR candidate (key_len={key_len}, key={bytes(key_bytes)!r})",
                    detail=plain.strip().replace("\n", " ")[:180],
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                    data={"xor_key_hex": key_bytes.hex(), "key_len": key_len},
                )
            )
    return findings


def solve_vigenere(text: str, matcher: FlagMatcher) -> list[Finding]:
    """Break polyalphabetic Vigenere ciphertext via Index of Coincidence + Chi-Squared frequency."""
    letters = [c.lower() for c in text if "a" <= c.lower() <= "z"]
    if len(letters) < 28 or len(letters) > 16_384:
        return []

    def _ic(seq: list[str]) -> float:
        n = len(seq)
        if n < 2:
            return 0.0
        counts: dict[str, int] = {}
        for ch in seq:
            counts[ch] = counts.get(ch, 0) + 1
        return sum(v * (v - 1) for v in counts.values()) / (n * (n - 1))

    scored_lens: list[tuple[float, int]] = []
    for k in range(2, min(17, len(letters) // 3)):
        avg_ic = sum(_ic(letters[i::k]) for i in range(k)) / k
        scored_lens.append((avg_ic, k))
    scored_lens.sort(reverse=True)

    findings: list[Finding] = []
    for _, klen in scored_lens[:4]:
        key_chars: list[str] = []
        for col in range(klen):
            col_seq = letters[col::klen]
            best_shift = 0
            best_chi = float("inf")
            for shift in range(26):
                counts = [0] * 26
                for ch in col_seq:
                    counts[(ord(ch) - 97 - shift) % 26] += 1
                n_col = len(col_seq)
                chi = 0.0
                for idx in range(26):
                    expected = _EN_FREQ[chr(97 + idx)] * n_col
                    chi += ((counts[idx] - expected) ** 2) / (expected or 1e-6)
                if chi < best_chi:
                    best_chi = chi
                    best_shift = shift
            key_chars.append(chr(97 + best_shift))

        key = "".join(key_chars)
        out: list[str] = []
        ki = 0
        for ch in text:
            if "a" <= ch <= "z":
                shift = ord(key_chars[ki % klen]) - 97
                out.append(chr(((ord(ch) - 97 - shift) % 26) + 97))
                ki += 1
            elif "A" <= ch <= "Z":
                shift = ord(key_chars[ki % klen]) - 97
                out.append(chr(((ord(ch) - 65 - shift) % 26) + 65))
                ki += 1
            else:
                out.append(ch)
        plain = "".join(out)
        flags = matcher.find_flags(plain)
        score = _english_score(plain)
        if flags or score >= 1.05:
            findings.append(
                Finding(
                    plugin="crypto",
                    title=f"Vigenere decrypted (key={key!r})",
                    detail=plain.strip()[:180],
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                    data={"vigenere_key": key},
                )
            )
    return findings


def crib_xor_prefix(data: bytes, prefix: str | None, matcher: FlagMatcher) -> list[Finding]:
    """Slide known flag prefix (e.g. `CTF{`) across ciphertext to recover repeating XOR key."""
    if not prefix or not data or len(data) > 4096:
        return []
    crib = f"{prefix}{{".encode("utf-8")
    if len(crib) < 4 or len(data) < len(crib):
        return []
    findings: list[Finding] = []
    seen_keys: set[bytes] = set()
    for offset in range(0, len(data) - len(crib) + 1):
        slc = data[offset : offset + len(crib)]
        if len(set(slc)) < 3:
            continue
        key_cand = bytes(slc[i] ^ crib[i] for i in range(len(crib)))
        if key_cand[: len(prefix)] == crib[: len(prefix)]:
            continue
        # Test key length = len(crib) or any cyclic rotation
        for klen in range(len(crib), min(16, len(data)) + 1):
            if klen != len(crib):
                continue
            rot = offset % klen
            full_key = key_cand[klen - rot :] + key_cand[: klen - rot]
            if full_key in seen_keys:
                continue
            plain_b = bytes(b ^ full_key[i % klen] for i, b in enumerate(data))
            try:
                plain = plain_b.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                continue
            flags = matcher.find_flags(plain)
            if flags:
                fl_hit = flags[0]
                pfx, rest = fl_hit.split("{", 1)
                inner_part = rest[:-1]
                if (
                    len(inner_part) < 6
                    or inner_part.lower().startswith(pfx.lower()[:4])
                    or (len(inner_part) <= 10 and difflib.SequenceMatcher(None, inner_part.lower(), pfx.lower()).ratio() > 0.55)
                ):
                    continue
                seen_keys.add(full_key)
                findings.append(
                    Finding(
                        plugin="crypto",
                        title=f"Known-prefix XOR crib match (key={full_key!r})",
                        detail=plain[:180],
                        confidence="high",
                        flag_candidate=fl_hit,
                        data={"xor_key": full_key.hex()},
                    )
                )
    return findings


def solve_lcg_text(text: str) -> list[Finding]:
    """Recover LCG (m, a, c) parameters from >= 5 consecutive integer outputs."""
    nums: list[int] = []
    for m in re.finditer(r"\b(\d{4,64})\b", text):
        nums.append(int(m.group(1)))
    if len(nums) < 5 or len(nums) > 30:
        return []
    # Compute t_i = X_{i+1} - X_i and m = gcd of (t_{i+2}*t_i - t_{i+1}^2)
    t = [nums[i + 1] - nums[i] for i in range(len(nums) - 1)]
    g = 0
    for i in range(len(t) - 2):
        val = abs(t[i + 2] * t[i] - t[i + 1] ** 2)
        g = math.gcd(g, val)
    if g <= max(nums):
        return []
    if math.gcd(t[0], g) != 1:
        return []
    a = (t[1] * pow(t[0], -1, g)) % g
    c = (nums[1] - a * nums[0]) % g
    # Verify all outputs
    for i in range(len(nums) - 1):
        if (a * nums[i] + c) % g != nums[i + 1]:
            return []
    nxt = (a * nums[-1] + c) % g
    return [
        Finding(
            plugin="crypto",
            title="LCG parameters recovered from consecutive outputs",
            detail=f"m={g}, a={a}, c={c} -> next={nxt}",
            confidence="high",
            data={"m": g, "a": a, "c": c, "next": nxt},
        )
    ]


def solve_ecdsa_nonce_reuse(text: str) -> list[Finding]:
    """Recover ECDSA nonce k and private key d when two signatures share the same r."""
    pat = re.compile(r"\b(n|r|s1|s2|z1|z2)\b\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
    vals: dict[str, int] = {}
    for m in pat.finditer(text):
        vals[m.group(1).lower()] = _parse_int(m.group(2))
    if not {"n", "r", "s1", "s2", "z1", "z2"} <= set(vals):
        return []
    n, r, s1, s2, z1, z2 = vals["n"], vals["r"], vals["s1"], vals["s2"], vals["z1"], vals["z2"]
    ds = (s1 - s2) % n
    if math.gcd(ds, n) != 1 or math.gcd(r, n) != 1:
        return []
    k = ((z1 - z2) * pow(ds, -1, n)) % n
    d = ((s1 * k - z1) * pow(r, -1, n)) % n
    return [
        Finding(
            plugin="crypto",
            title="ECDSA reused-nonce private key recovered",
            detail=f"k={hex(k)}, d={hex(d)}",
            confidence="high",
            data={"k": str(k), "d": str(d)},
        )
    ]


_CRYPTO_SRC_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "Elliptic Curve Cryptography (ECC)",
        re.compile(r"\b(?:EllipticCurve|ECDSA|ecdsa|Point|multiply|point_add|GF\(|Zmod\()"),
        "Check curve order smoothness (Pohlig-Hellman), p == order (Smart's attack), invalid-curve points, and reused signature nonces.",
    ),
    (
        "Lattice / Coppersmith Construction",
        re.compile(r"(?:PolynomialRing|small_roots|\.LLL\(|\.BKZ\(|IntegerLattice|matrix\s*\()"),
        "Model linear relations / small unknown roots with LLL reduction or Coppersmith's univariate/multivariate bounds.",
    ),
    (
        "Number-Theoretic / RSA / Quadratic Residuosity",
        re.compile(r"\b(?:getPrime|bytes_to_long|long_to_bytes|legendre_symbol|kronecker|CRT|crt|isPrime|nextPrime)\b"),
        "Audit prime generation bit-size/bounds, leaked partial bits, multiplicative homomorphisms, and modulus reuse.",
    ),
    (
        "PRNG / Stream State Construction",
        re.compile(r"(?:\brandom\.(?:getrandbits|randint|randrange|seed)\b|\bRandom\s*\(|\bMT19937\b)"),
        "Mersenne Twister / Python `random` is non-cryptographic; 624 32-bit outputs or timestamp seeding allow full state recovery.",
    ),
    (
        "Symmetric / AEAD Mode Construction",
        re.compile(r"\b(?:AES\.new|MODE_ECB|MODE_CBC|MODE_CTR|MODE_GCM|ChaCha20|GHASH)\b"),
        "Verify unique nonces per key (CTR/GCM), padding oracle resistance (CBC), and independence across block boundaries (ECB).",
    ),
)


def audit_crypto_source(blob: str, source: str) -> list[Finding]:
    """Identify cryptographic primitives and attack surfaces in Python/Sage challenge source."""
    if not source.endswith((".py", ".sage", ".txt")) and "inline" not in source:
        return []
    findings: list[Finding] = []
    for title, pat, advice in _CRYPTO_SRC_RULES:
        if pat.search(blob):
            findings.append(
                Finding(
                    plugin="crypto",
                    title=f"Crypto source primitive: {title}",
                    detail=f"[{source}] {advice}",
                    confidence="info",
                )
            )
    return findings


def detect_ecb_blocks(blob: str, source: str) -> list[Finding]:
    """Detect repeated 16-byte blocks in hex or Base64 ciphertexts (AES-ECB indicator)."""
    findings: list[Finding] = []
    for line in blob.splitlines():
        s = line.strip()
        raw: bytes | None = None
        if len(s) >= 64 and len(s) % 32 == 0 and re.fullmatch(r"[0-9a-fA-F]+", s):
            raw = bytes.fromhex(s)
        elif len(s) >= 44 and re.fullmatch(r"[A-Za-z0-9+/=]+", s):
            try:
                cand = base64.b64decode(s, validate=True)
                if len(cand) >= 32 and len(cand) % 16 == 0:
                    raw = cand
            except (binascii.Error, ValueError):
                pass
        if raw and len(raw) >= 32 and len(raw) % 16 == 0:
            blocks = [raw[i : i + 16] for i in range(0, len(raw), 16)]
            dups = len(blocks) - len(set(blocks))
            if dups > 0:
                findings.append(
                    Finding(
                        plugin="crypto",
                        title="Repeated 16-byte ciphertext blocks (AES-ECB indicator)",
                        detail=f"[{source}] {dups} duplicate 16-byte blocks out of {len(blocks)}",
                        confidence="medium",
                        data={"total_blocks": len(blocks), "duplicate_blocks": dups},
                    )
                )
    return findings


def identify_hashes(blob: str, source: str) -> list[Finding]:
    """Identify hash algorithms (MD5/SHA1/SHA256/SHA512/bcrypt/Argon2) and length-extension risks."""
    findings: list[Finding] = []
    hash_specs = (
        ("MD5 / NTLM (128-bit)", re.compile(r"\b[0-9a-fA-F]{32}\b")),
        ("SHA-1 (160-bit)", re.compile(r"\b[0-9a-fA-F]{40}\b")),
        ("SHA-256 (256-bit)", re.compile(r"\b[0-9a-fA-F]{64}\b")),
        ("SHA-512 (512-bit)", re.compile(r"\b[0-9a-fA-F]{128}\b")),
        ("bcrypt", re.compile(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}")),
        ("Argon2", re.compile(r"\$argon2(?:id|i|d)\$[^\s]+")),
        ("Unix crypt ($1/$5/$6)", re.compile(r"\$(?:1|5|6)\$[^\s:]+")),
    )
    found_summary: list[str] = []
    for label, pat in hash_specs:
        matches = pat.findall(blob)
        if matches:
            # Skip raw SHA/MD5 if it looks like a pure RSA hex variable line
            if "128-bit" in label or "160-bit" in label or "256-bit" in label or "512-bit" in label:
                clean_hits = [m for m in matches if not re.search(rf"\b[necpq]\s*[:=]\s*0x{m}", blob, re.I)]
            else:
                clean_hits = matches
            if clean_hits:
                found_summary.append(f"{label}: {clean_hits[0][:24]}... ({len(clean_hits)}x)")

    if found_summary:
        findings.append(
            Finding(
                plugin="crypto",
                title="Hash format identification",
                detail=f"[{source}] " + " | ".join(found_summary[:5]),
                confidence="info",
            )
        )

    if re.search(r"(?:md5|sha1|sha256)\s*\(\s*(?:secret|key|salt)\s*\+", blob, re.IGNORECASE):
        findings.append(
            Finding(
                plugin="crypto",
                title="Merkle-Damgard secret-prefix MAC pattern (length-extension risk)",
                detail=f"[{source}] `H(secret + msg)` is vulnerable to hash length extension; use `hmac` instead.",
                confidence="medium",
            )
        )
    return findings


def audit_aes_mistakes(blob: str, source: str) -> list[Finding]:
    """Detect AES implementation flaws: ECB mode, hardcoded/zero IVs, static CTR/GCM nonces, and reused IV prefixes."""
    findings: list[Finding] = []
    if re.search(r"AES\.MODE_ECB|createCipheriv\([^)]*ecb", blob, re.IGNORECASE):
        findings.append(
            Finding(
                plugin="crypto",
                title="AES-ECB mode detected in source",
                detail=f"[{source}] ECB mode leaks identical plaintext blocks; use AES-GCM or authenticated CBC with random IV.",
                confidence="high",
            )
        )
    if re.search(r"AES\.new\([^)]*(?:MODE_CBC|MODE_CTR|MODE_GCM)[^)]*(?:b['\"]\\x00['\"]\s*\*|nonce\s*=\s*b['\"]|iv\s*=\s*b['\"])", blob):
        findings.append(
            Finding(
                plugin="crypto",
                title="Static / hardcoded AES IV or nonce detected",
                detail=f"[{source}] Reusing an IV/nonce in CBC/CTR/GCM compromises confidentiality and tag integrity.",
                confidence="high",
            )
        )

    # Check multiple hex ciphertexts for shared 16-byte IV prefix
    hex_cts = [line.strip() for line in blob.splitlines() if len(line.strip()) >= 64 and len(line.strip()) % 32 == 0 and re.fullmatch(r"[0-9a-fA-F]+", line.strip())]
    if len(hex_cts) >= 2:
        prefixes = [ct[:32].lower() for ct in hex_cts]
        if len(prefixes) > len(set(prefixes)):
            findings.append(
                Finding(
                    plugin="crypto",
                    title="Reused 16-byte leading IV/nonce across ciphertexts",
                    detail=f"[{source}] Multiple ciphertexts share the same first 16 bytes ({prefixes[0]}).",
                    confidence="medium",
                )
            )
    return findings


def solve_utf16_and_mod_ciphers(
    text: str,
    matcher: FlagMatcher,
    flag_prefix: str | None = None,
    source: str = "inline",
) -> list[Finding]:
    """Decode UTF-16-BE packed codepoints (Transformation) and mod-37/mod-41 integer ciphers (basic-mod1/2)."""
    findings: list[Finding] = []
    # 1. Packed UTF-16 big-endian string (2 ASCII bytes packed into 1 Unicode BMP char)
    stripped = text.strip()
    if 3 <= len(stripped) <= 256 and any(ord(ch) > 255 for ch in stripped):
        try:
            packed = stripped.encode("utf-16-be")
            if all(32 <= b <= 126 or b in (9, 10, 13) for b in packed):
                asc = packed.decode("ascii")
                fls = matcher.find_flags(asc)
                if fls or (flag_prefix and asc.startswith(flag_prefix)):
                    findings.append(
                        Finding(
                            plugin="crypto",
                            title="UTF-16-BE packed ASCII decoded",
                            detail=f"[{source}] {asc[:160]}",
                            confidence="high",
                            flag_candidate=fls[0] if fls else None,
                        )
                    )
        except UnicodeEncodeError:
            pass

    # 2. Integer mod-37 (`A-Z0-9_`) and mod-41 modular inverse ciphers
    tokens = re.findall(r"\b\d+\b", text)
    if 6 <= len(tokens) <= 128 and re.fullmatch(r"[\d\s,;:\[\]()]+", text.strip()):
        nums = [int(t) for t in tokens]
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"
        pfx = flag_prefix or "picoCTF"
        fls41: list[str] = []
        # mod 41 modular inverse (maps 1..37 -> A.._) checked first so exact inverses take precedence over mod 37
        if all(1 <= (n % 41) for n in nums):
            invs = [pow(n % 41, -1, 41) for n in nums]
            if all(1 <= v <= 37 for v in invs):
                cand41 = "".join(alphabet[v - 1] for v in invs)
                wrapped41 = f"{pfx}{{{cand41}}}"
                fls41 = matcher.find_flags(wrapped41)
                findings.append(
                    Finding(
                        plugin="crypto",
                        title="Modular-41 multiplicative inverse alphabet decoded",
                        detail=f"[{source}] {cand41}",
                        confidence="high" if fls41 else "medium",
                        flag_candidate=fls41[0] if fls41 else None,
                    )
                )
        # mod 37
        chars_m37 = [alphabet[n % 37] for n in nums]
        cand37 = "".join(chars_m37)
        if all(c.isalnum() or c == "_" for c in cand37):
            wrapped37 = f"{pfx}{{{cand37}}}"
            fls37 = matcher.find_flags(wrapped37)
            findings.append(
                Finding(
                    plugin="crypto",
                    title="Modular-37 alphabet mapping decoded",
                    detail=f"[{source}] {cand37}",
                    confidence="medium" if not fls41 else "low",
                    flag_candidate=None if fls41 else (fls37[0] if fls37 else None),
                )
            )
    return findings


def _extract_inline_cipher_candidates(text: str) -> list[str]:
    """Extract likely cipher tokens from a natural-language prompt without shifting English prose."""
    stripped = text.strip()
    if not stripped:
        return []
    words = stripped.split()
    prose_markers = sum(
        1 for w in ("the", "this", "can", "you", "your", "download", "encrypt", "decrypt", "message", "wrap", "flag")
        if re.search(rf"\b{w}\b", stripped, re.IGNORECASE)
    )
    if prose_markers < 2 and len(words) <= 4:
        return [stripped]

    cands: list[str] = []
    for m in re.finditer(r"\b[A-Za-z0-9_]{2,16}\{[^}\r\n]{3,128}\}", stripped):
        tok = m.group(0)
        inner = tok.split("{", 1)[1][:-1].strip().lower()
        if inner not in {"...", "example", "phrase", "decrypted_message", "flag", "redacted"} and not re.fullmatch(r"<[^>]+>|\.{2,}", inner):
            cands.append(tok)
    for m in re.finditer(r"(?<![A-Za-z0-9_])([A-Za-z0-9+/=_-]{12,512}|[A-Z]{6,64})(?![A-Za-z0-9_])", stripped):
        tok = m.group(1)
        if tok.lower() not in {"cryptography", "cybersecurity"} and tok not in cands:
            cands.append(tok)
    for line in stripped.splitlines():
        ls = line.strip()
        if 6 <= len(ls) <= 512 and " " not in ls and ls not in cands:
            cands.append(ls)
    return cands


def _vigenere_decrypt_with_key(text: str, key: str) -> str:
    clean_key = [ord(c.lower()) - 97 for c in key if "a" <= c.lower() <= "z"]
    if not clean_key:
        return text
    out: list[str] = []
    ki = 0
    klen = len(clean_key)
    for ch in text:
        if "a" <= ch <= "z":
            out.append(chr(((ord(ch) - 97 - clean_key[ki % klen]) % 26) + 97))
            ki += 1
        elif "A" <= ch <= "Z":
            out.append(chr(((ord(ch) - 65 - clean_key[ki % klen]) % 26) + 65))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def solve_vigenere_with_prompt_key(
    text_blobs: list[tuple[str, str]],
    prompt: str | None,
    matcher: FlagMatcher,
    req_prefix: str | None = None,
) -> list[Finding]:
    """Decrypt Vigenere ciphertexts using explicit keys extracted from the prompt text."""
    if not prompt:
        return []
    keys: list[str] = []
    for pat in (
        r'\bkey\s*(?:is|of|:|=)?\s*["\']([A-Za-z]{3,32})["\']',
        r'\bwith\s+(?:the\s+|this\s+)?key\s*(?:of|is|:|=)?\s*["\']?([A-Za-z]{3,32})["\']?',
    ):
        for m in re.finditer(pat, prompt, re.IGNORECASE):
            k = m.group(1)
            if k.lower() not in {"this", "that", "here", "the"} and k not in keys:
                keys.append(k)
    if not keys:
        return []

    findings: list[Finding] = []
    targets: list[tuple[str, str]] = []
    for src, blob in text_blobs:
        if src == "inline text":
            for tok in re.findall(r"\b([A-Z]{6,64}|[A-Za-z]{4,16}\{[^}\r\n]{3,128}\})\b", prompt):
                if tok not in keys:
                    targets.append(("inline token", tok))
        elif len(blob) <= 16_384 and "table.txt" not in src.lower() and not src.endswith((".py", ".sage")):
            targets.append((src, blob.strip()))

    pfx = req_prefix or matcher.prefix or "academy"
    for key in keys[:4]:
        for src, target in targets:
            plain = _vigenere_decrypt_with_key(target, key)
            flags = matcher.find_flags(plain)
            if not flags and re.fullmatch(r"[A-Z0-9_]{6,48}", plain) and src == "inline token":
                cand = f"{pfx}{{{plain}}}"
                flags = matcher.find_flags(cand)
            if flags or _english_score(plain) >= 1.05:
                findings.append(
                    Finding(
                        plugin="crypto",
                        title=f"Vigenere decrypted with prompt key {key!r}",
                        detail=f"[{src}] {plain[:180]}",
                        confidence="high" if flags else "medium",
                        flag_candidate=flags[0] if flags else None,
                        data={"key": key},
                    )
                )
    return findings


def solve_block_transposition(
    text: str,
    matcher: FlagMatcher,
    source: str = "inline",
) -> list[Finding]:
    """Try all k! permutations of fixed-size character blocks (k=2, 3, 4)."""
    if not (9 <= len(text) <= 4096) or "-----BEGIN " in text:
        return []
    stripped = text.rstrip("\r\n")
    best: tuple[float, int, tuple[int, ...], str, list[str]] | None = None
    for bsize in (3, 4, 2):
        if len(stripped) < bsize * 2:
            continue
        rem = len(stripped) % bsize
        body = stripped[: len(stripped) - rem]
        tail = stripped[len(stripped) - rem :] if rem else ""
        for perm in itertools.permutations(range(bsize)):
            if perm == tuple(range(bsize)):
                continue
            chunks = [
                "".join(body[i + p] for p in perm)
                for i in range(0, len(body), bsize)
            ]
            cand = "".join(chunks) + tail
            flags = [
                fl for fl in matcher.find_flags(cand)
                if matcher.prefix or fl.split("{", 1)[0].lower() in KNOWN_CTF_PREFIXES
            ]
            sc = _english_score(cand) + (20.0 if flags else 0.0)
            if flags or sc >= 1.35:
                if best is None or sc > best[0]:
                    best = (sc, bsize, perm, cand, flags)
    if best is None:
        return []
    _, bsize, perm, cand, flags = best
    return [
        Finding(
            plugin="crypto",
            title=f"Block transposition (k={bsize}, perm={perm}) decoded",
            detail=f"[{source}] {cand[:180]!r}",
            confidence="high" if flags else "medium",
            flag_candidate=flags[0] if flags else None,
        )
    ]


def solve_paired_leak_files(
    text_blobs: list[tuple[str, str]],
    prompt: str | None,
    matcher: FlagMatcher,
) -> list[Finding]:
    """Correlate equal-line-count leak files (e.g., usernames.txt + passwords.txt) via target in prompt."""
    if not prompt or len(text_blobs) < 2:
        return []
    file_lines = [
        (src, [ln.strip() for ln in blob.splitlines()])
        for src, blob in text_blobs
        if src != "inline text" and "\n" in blob
    ]
    if len(file_lines) < 2:
        return []

    prompt_tokens = {
        tok for tok in re.findall(r"[A-Za-z0-9_.-]{4,32}", prompt)
        if tok.lower() not in {"password", "usernames", "passwords", "download", "leak", "user", "corresponds", "first", "second"}
    }
    findings: list[Finding] = []
    for i in range(len(file_lines)):
        src_a, lines_a = file_lines[i]
        if len(lines_a) < 5:
            continue
        for j in range(len(file_lines)):
            if i == j:
                continue
            src_b, lines_b = file_lines[j]
            if len(lines_a) != len(lines_b):
                continue
            for idx, val_a in enumerate(lines_a):
                if val_a in prompt_tokens:
                    secret_b = lines_b[idx]
                    decoded_hits = decode_pipeline(secret_b, matcher, max_depth=3, include_classical=True)
                    flags = matcher.find_flags(secret_b)
                    best_flag = next(
                        (h.flags[0] for h in decoded_hits if h.flags),
                        flags[0] if flags else None,
                    )
                    findings.append(
                        Finding(
                            plugin="crypto",
                            title=f"Paired leak correlation ({src_a}[{idx}]={val_a} -> {src_b})",
                            detail=f"Extracted {secret_b!r}" + (
                                f" -> {decoded_hits[0].value!r}" if decoded_hits else ""
                            ),
                            confidence="high" if best_flag else "medium",
                            flag_candidate=best_flag,
                            data={"line_index": idx, "raw": secret_b},
                        )
                    )
                    if best_flag:
                        return findings
    return findings


def solve_wav_morse(
    wav_path: Path,
    matcher: FlagMatcher,
    req_prefix: str | None = None,
) -> list[Finding]:
    """Demodulate tone-keyed Morse code directly from a PCM WAV audio file using stdlib wave/array."""
    import array

    try:
        with wave.open(str(wav_path), "rb") as wf:
            n_ch = wf.getnchannels()
            sw = wf.getsampwidth()
            sr = wf.getframerate()
            n_frames = wf.getnframes()
            if sw != 2 or sr < 4000 or n_frames <= 0 or n_frames > 10_000_000:
                return []
            raw = wf.readframes(n_frames)
    except (wave.Error, OSError, EOFError):
        return []

    samples = array.array("h")
    samples.frombytes(raw[: len(raw) - (len(raw) % 2)])
    if n_ch > 1:
        samples = samples[::n_ch]

    win = max(1, sr // 100)
    rms: list[float] = []
    for i in range(0, len(samples) - win + 1, win):
        blk = samples[i : i + win]
        rms.append(math.sqrt(sum(v * v for v in blk) / win))
    if len(rms) < 20:
        return []

    hi = sorted(rms)[int(0.92 * len(rms))]
    lo = sorted(rms)[int(0.20 * len(rms))]
    if hi <= lo * 2.0 + 10.0:
        return []
    thresh = lo + 0.40 * (hi - lo)

    runs: list[tuple[bool, int]] = []
    cur_on = rms[0] > thresh
    cur_len = 1
    for r in rms[1:]:
        is_on = r > thresh
        if is_on == cur_on:
            cur_len += 1
        else:
            runs.append((cur_on, cur_len))
            cur_on = is_on
            cur_len = 1
    runs.append((cur_on, cur_len))

    on_durs = sorted(ln for is_on, ln in runs if is_on and ln >= 2)
    if len(on_durs) < 8:
        return []
    unit_on = on_durs[0]
    best_split = unit_on * 2.0
    max_gap = 0
    for a, b in zip(on_durs, on_durs[1:]):
        if b - a > max_gap and a >= unit_on and b <= on_durs[-1]:
            max_gap = b - a
            best_split = (a + b) / 2.0
    dit_est = sum(d for d in on_durs if d <= best_split) / max(1, sum(1 for d in on_durs if d <= best_split))

    while runs and not runs[0][0]:
        runs.pop(0)
    while runs and not runs[-1][0]:
        runs.pop()

    morse_parts: list[str] = []
    for is_on, ln in runs:
        if ln < 2:
            continue
        if is_on:
            morse_parts.append("." if ln <= best_split else "-")
        else:
            if ln >= dit_est * 4.8:
                morse_parts.append(" / ")
            elif ln >= dit_est * 2.0:
                morse_parts.append(" ")

    morse_str = "".join(morse_parts).strip()
    decoded = _try_morse(morse_str)
    if not decoded or len(decoded) < 3:
        return []

    joined = "_".join(decoded.split())
    pfx = req_prefix or matcher.prefix or "academy"
    wrapped = f"{pfx}{{{joined}}}"
    flags = matcher.find_flags(wrapped) or matcher.find_flags(decoded)
    return [
        Finding(
            plugin="crypto",
            title="WAV audio Morse code demodulated",
            detail=f"[{wav_path.name}] {decoded} (morse={morse_str[:90]})",
            confidence="high" if flags else "medium",
            flag_candidate=flags[0] if flags else None,
            artifact_path=str(wav_path),
            data={"decoded_words": decoded, "morse": morse_str},
        )
    ]


class CryptoPlugin(BasePlugin):
    """Decodes layered encodings, Vigenere/XOR, LCG/ECDSA flaws, ECB blocks, and hardened RSA/Rabin."""

    name = "crypto"
    category = "crypto"
    description = "Layered encodings (+Zlib/ROT47/Affine/Vigenere), XOR (+crib), hardened RSA/Rabin/PEM, LCG, ECDSA, and ECB detector"
    priority = 20

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(ctx.text) or any(
            a.size <= 512 * 1024
            or "WAV" in a.magic_type
            or a.path.suffix.lower() in {".wav", ".txt", ".ppm", ".png", ".jpg", ".jpeg", ".bmp"}
            for a in ctx.artifacts
        )

    def run(self, ctx: ChallengeContext) -> PluginResult:
        req_prefix = ctx.flag_prefix or detect_prompt_flag_prefix(ctx.text)
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []
        notes: list[str] = []

        text_blobs: list[tuple[str, str]] = []
        binary_blobs: list[tuple[str, bytes]] = []
        large_text_corpora: list[tuple[str, str]] = []
        large_text_paths: list[Path] = []
        ppm_paths: list[Path] = []
        image_paths: list[Path] = []
        if ctx.text:
            text_blobs.append(("inline text", ctx.text))

        # Batch check for AES CPA power-trace datasets (many .txt files)
        cpa_handled_names: set[str] = set()
        txt_arts = [a for a in ctx.artifacts if a.path.suffix.lower() == ".txt" and a.size <= 256 * 1024]
        if len(txt_arts) >= 12:
            try:
                sample_head = txt_arts[0].path.read_text(encoding="utf-8", errors="ignore")[:600]
            except OSError:
                sample_head = ""
            if "Power trace:" in sample_head:
                findings.extend(solve_aes_cpa_traces([a.path for a in txt_arts], matcher, req_prefix=req_prefix))
                cpa_handled_names = {a.path.name for a in txt_arts}

        for artifact in ctx.artifacts:
            if artifact.path.name in cpa_handled_names:
                continue
            sfx = artifact.path.suffix.lower()
            if "WAV" in artifact.magic_type or sfx == ".wav":
                findings.extend(solve_wav_morse(artifact.path, matcher, req_prefix=req_prefix))
                continue
            if sfx == ".ppm":
                ppm_paths.append(artifact.path)
                continue
            if sfx in {".png", ".jpg", ".jpeg", ".bmp"} and artifact.size <= 8 * 1024 * 1024:
                image_paths.append(artifact.path)
            if artifact.size > 512 * 1024:
                if "text" in artifact.magic_type.lower() or sfx in {".txt", ".out", ".json"}:
                    large_text_paths.append(artifact.path)
                    if artifact.size <= 10 * 1024 * 1024:
                        with artifact.path.open("r", encoding="utf-8", errors="ignore") as fh:
                            large_text_corpora.append((artifact.path.name, fh.read(1_000_000)))
                notes.append(f"Skipped {artifact.path.name} (>512 KB)")
                continue
            raw = artifact.path.read_bytes()
            raw_lat = raw.decode("latin-1")
            if "-----BEGIN " in raw_lat and "text" not in artifact.magic_type.lower():
                text_blobs.append((f"{artifact.path.name}:embedded_pem", raw_lat))
            for hx_m in re.finditer(rb"[0-9a-fA-F]{64,65536}", raw):
                hx_bytes = hx_m.group(0)
                if len(hx_bytes) % 2 == 0:
                    try:
                        dec_s = bytes.fromhex(hx_bytes.decode("ascii")).decode("utf-8", errors="ignore")
                        if "-----BEGIN " in dec_s or _printable_ratio(dec_s) >= 0.90:
                            text_blobs.append((f"{artifact.path.name}:hex_metadata", dec_s))
                    except ValueError:
                        pass
            if "text" in artifact.magic_type.lower() or (
                not any(k in artifact.magic_type for k in ("JPEG", "PNG", "GIF", "Bitmap", "PDF", "ZIP", "ELF", "PE/", "WAV"))
                and _printable_ratio(raw_lat) >= 0.85
            ):
                text_blobs.append((artifact.path.name, raw.decode("utf-8", errors="ignore")))
            else:
                binary_blobs.append((artifact.path.name, raw))
                xor_hits = solve_single_byte_xor(raw, matcher)
                if not any(f.flag_candidate for f in xor_hits):
                    xor_hits.extend(solve_repeating_key_xor(raw, matcher))
                if not any(f.flag_candidate for f in xor_hits):
                    xor_hits.extend(crib_xor_prefix(raw, ctx.flag_prefix, matcher))
                if not any(f.flag_candidate for f in xor_hits):
                    xor_hits.extend(solve_lfsr_known_plaintext(raw, matcher, source=artifact.path.name))
                for f in xor_hits:
                    f.artifact_path = str(artifact.path)
                findings.extend(xor_hits)

        extra_sub_corpus: str | None = None
        if large_text_corpora:
            extra_sub_corpus = large_text_corpora[0][1]
        elif len(text_blobs) >= 2:
            _, largest_txt = max(
                ((s, b) for s, b in text_blobs if s != "inline text" and not s.endswith((".py", ".sage"))),
                key=lambda item: len(item[1]),
                default=("", ""),
            )
            if len(largest_txt) >= 400:
                extra_sub_corpus = largest_txt

        for source, blob in text_blobs:
            if source == "inline text":
                candidates = _extract_inline_cipher_candidates(blob)
            else:
                candidates = [blob.strip()]
                for line in blob.splitlines():
                    stripped = line.strip()
                    if 6 <= len(stripped) <= 4096 and stripped not in candidates:
                        candidates.append(stripped)

            is_code_file = source.lower().endswith(
                (".php", ".html", ".htm", ".js", ".ts", ".jsx", ".tsx", ".css", ".sql", ".tpl", ".c", ".cpp", ".java", ".py", ".sage", ".md")
            )
            if "-----BEGIN " not in blob:
                for cand in candidates[:40]:
                    for hit in decode_pipeline(cand, matcher, include_classical=not is_code_file):
                        flag_cand = hit.flags[0] if hit.flags else None
                        if not flag_cand and req_prefix and any("railfence" in s for s in hit.chain):
                            m_phr = re.search(r"flag\s+is\s*:\s*([A-Za-z0-9_]{4,64})", hit.value, re.IGNORECASE)
                            if m_phr:
                                wrapped_rf = f"{req_prefix}{{{m_phr.group(1)}}}"
                                fl_rf = matcher.find_flags(wrapped_rf)
                                if fl_rf:
                                    flag_cand = fl_rf[0]
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title=f"Decoded via {' -> '.join(hit.chain)}",
                                detail=f"[{source}] {hit.value[:200]}",
                                confidence="high" if flag_cand else "medium",
                                flag_candidate=flag_cand,
                                data={"chain": hit.chain},
                            )
                        )
                if source != "inline text" and not is_code_file:
                    findings.extend(solve_block_transposition(blob, matcher, source=source))

            # 2. Hex-encoded XOR check on short hex lines or `enc = <hex>` assignments
            for line in candidates[:20]:
                assign_hx = re.match(r"^\s*(?:enc|ct|ciphertext|cipher|encrypted)\s*[:=]\s*['\"]?([0-9a-fA-F]{8,4096})['\"]?\s*$", line, re.I)
                cleaned = assign_hx.group(1) if assign_hx else re.sub(r"\s+", "", line)
                if (
                    4 <= len(cleaned) <= 4096
                    and len(cleaned) % 2 == 0
                    and re.fullmatch(r"[0-9a-fA-F]+", cleaned)
                ):
                    raw_hex = bytes.fromhex(cleaned)
                    xor_hits = solve_single_byte_xor(raw_hex, matcher)
                    if not any(f.flag_candidate for f in xor_hits):
                        xor_hits.extend(solve_repeating_key_xor(raw_hex, matcher))
                    if not any(f.flag_candidate for f in xor_hits):
                        xor_hits.extend(crib_xor_prefix(raw_hex, ctx.flag_prefix, matcher))
                    findings.extend(xor_hits)

            # 2b. Base64-wrapped binary blob -> raw XOR / bit-rotation check
            compact_blob = "".join(blob.split())
            if len(compact_blob) >= 16 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact_blob):
                padded_b64 = compact_blob + "=" * ((4 - len(compact_blob) % 4) % 4)
                for fn in (base64.b64decode, base64.urlsafe_b64decode):
                    try:
                        decoded_raw = fn(padded_b64)
                    except (binascii.Error, ValueError):
                        continue
                    if decoded_raw and _printable_ratio(decoded_raw.decode("latin-1")) < 0.85:
                        preview = decoded_raw[:80].decode("latin-1", errors="replace")
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title="Base64 decoded to mixed/binary payload",
                                detail=f"[{source}] {len(decoded_raw)} bytes; head={preview!r}",
                                confidence="info",
                            )
                        )
                        findings.extend(solve_single_byte_xor(decoded_raw, matcher))
                        for rot in range(1, 8):
                            rotated = bytes(((b << rot) | (b >> (8 - rot))) & 0xFF for b in decoded_raw)
                            rot_txt = rotated.decode("latin-1")
                            rot_flags = matcher.find_flags(rot_txt)
                            if rot_flags or _english_score(rot_txt) >= 0.75:
                                findings.append(
                                    Finding(
                                        plugin=self.name,
                                        title=f"Bit-rotated (rol {rot}) Base64 payload",
                                        detail=f"[{source}] {rot_txt[:160]}",
                                        confidence="high" if rot_flags else "medium",
                                        flag_candidate=rot_flags[0] if rot_flags else None,
                                    )
                                )
                    break

            # 3. Vigenere, Substitution, LFSR/Symmetric/Z3, RSA/Rabin, LCG, ECDSA, MT19937, AES-GCM, ECC, ECB, Hash & Source audits
            if source != "inline text" and not source.endswith((".py", ".sage")) and "-----BEGIN " not in blob:
                findings.extend(solve_vigenere(blob, matcher))
                findings.extend(
                    solve_substitution_cipher(
                        blob,
                        matcher,
                        source=source,
                        extra_corpus=extra_sub_corpus,
                        flag_prefix=req_prefix,
                    )
                )
            if "-----BEGIN " in blob:
                findings.extend(extract_csr_and_cert_flags(blob, matcher, source=source))
            findings.extend(solve_rsa_text(blob, matcher, allow_network=ctx.allow_network, flag_prefix=req_prefix))
            findings.extend(solve_diffie_hellman_text(blob, matcher, source=source))
            findings.extend(solve_utf16_and_mod_ciphers(blob, matcher, flag_prefix=req_prefix, source=source))
            findings.extend(solve_symmetric_cipher_params(blob, matcher, extra_blobs=binary_blobs, source=source))
            findings.extend(solve_python_cipher_z3(blob, blob, matcher, source=source))
            findings.extend(solve_lcg_text(blob))
            findings.extend(solve_ecdsa_nonce_reuse(blob))
            findings.extend(solve_mt19937_text(blob))
            findings.extend(solve_aes_gcm_text(blob))
            findings.extend(solve_ecc_text(blob))
            findings.extend(detect_ecb_blocks(blob, source))
            findings.extend(identify_hashes(blob, source))
            findings.extend(audit_aes_mistakes(blob, source))
            findings.extend(audit_crypto_source(blob, source))

        findings.extend(solve_vigenere_with_prompt_key(text_blobs, ctx.text, matcher, req_prefix=req_prefix))
        findings.extend(solve_paired_leak_files(text_blobs, ctx.text, matcher))

        # 3b. Cross-binary many-time-pad / reused keystream XOR check
        for idx_a in range(len(binary_blobs)):
            for idx_b in range(idx_a + 1, min(len(binary_blobs), 6)):
                name_a, ba = binary_blobs[idx_a]
                name_b, bb = binary_blobs[idx_b]
                n_cmp = min(len(ba), len(bb), 65_536)
                if n_cmp < 12:
                    continue
                xored = bytes(ba[i] ^ bb[i] for i in range(n_cmp))
                x_txt = xored.decode("latin-1")
                for flg in matcher.find_flags(x_txt):
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title=f"Cross-binary XOR flag ({name_a} ^ {name_b})",
                            detail=flg,
                            confidence="high",
                            flag_candidate=flg,
                        )
                    )

        # 3c. Cross-file RSA private-key decryption across binary ciphertexts & image-embedded keys
        findings.extend(solve_rsa_private_key_decrypt(text_blobs, binary_blobs, matcher, allow_network=ctx.allow_network))

        # 4. Cross-file / prompt-plus-file correlated parameter solving (e.g., chal.py + output.txt or chal.py + prompt ciphertext)
        ordered_blobs = [b for s, b in text_blobs if s != "inline text"] + [b for s, b in text_blobs if s == "inline text"]
        if len(ordered_blobs) >= 2:
            combined_blob = "\n".join(ordered_blobs)
            if len(combined_blob) <= 1_048_576:
                seen_details = {(f.title, f.detail) for f in findings}
                for fn in (
                    lambda t: solve_rsa_text(t, matcher, allow_network=ctx.allow_network, flag_prefix=req_prefix),
                    lambda t: solve_diffie_hellman_text(t, matcher, source="combined"),
                    lambda t: solve_symmetric_cipher_params(t, matcher, extra_blobs=binary_blobs, source="combined"),
                    lambda t: solve_timestamped_aes(t, matcher, source="combined"),
                    lambda t: solve_nibble_base16_ciphers(t, matcher, flag_prefix=req_prefix, source="combined"),
                    lambda t: solve_custom_python_ciphers(t, matcher, flag_prefix=req_prefix, source="combined"),
                    lambda t: solve_ntru_small_lattice(t, matcher, source="combined"),
                    lambda t: solve_linear_aes_zero_sbox(t, matcher, source="combined"),
                    lambda t: solve_lfsr_python_and_config(t, matcher, source="combined"),
                    lambda t: solve_xtraordinary_xor(t, matcher, source="combined"),
                    lambda t: solve_linear_recurrence_matrix(t, matcher, source="combined"),
                    lambda t: solve_python_cipher_z3(t, t, matcher, source="combined"),
                    solve_lcg_text,
                    solve_ecdsa_nonce_reuse,
                    solve_aes_gcm_text,
                    solve_ecc_text,
                ):
                    for cf in fn(combined_blob):
                        if (cf.title, cf.detail) not in seen_details:
                            seen_details.add((cf.title, cf.detail))
                            findings.append(cf)
        elif text_blobs:
            single_src, single_blob = text_blobs[0]
            if len(single_blob) <= 262_144:
                seen_details = {(f.title, f.detail) for f in findings}
                for fn in (
                    lambda t: solve_timestamped_aes(t, matcher, source=single_src),
                    lambda t: solve_nibble_base16_ciphers(t, matcher, flag_prefix=req_prefix, source=single_src),
                    lambda t: solve_custom_python_ciphers(t, matcher, flag_prefix=req_prefix, source=single_src),
                    lambda t: solve_ntru_small_lattice(t, matcher, source=single_src),
                    lambda t: solve_linear_aes_zero_sbox(t, matcher, source=single_src),
                    lambda t: solve_lfsr_python_and_config(t, matcher, source=single_src),
                    lambda t: solve_xtraordinary_xor(t, matcher, source=single_src),
                    lambda t: solve_linear_recurrence_matrix(t, matcher, source=single_src),
                ):
                    for cf in fn(single_blob):
                        if (cf.title, cf.detail) not in seen_details:
                            seen_details.add((cf.title, cf.detail))
                            findings.append(cf)

        # 5. Specialized large-file, visual-crypto PPM, and pixel-averaged image solvers
        all_source_text = "\n".join(b for _, b in text_blobs)
        if not any(f.flag_candidate for f in findings):
            for ltp in large_text_paths:
                findings.extend(solve_kronecker_lagrange_interpolation(ltp, all_source_text, matcher))
            for ppm_p in ppm_paths:
                findings.extend(solve_aes_abc_ppm(ppm_p, all_source_text, matcher))
        if image_paths and not any(f.flag_candidate for f in findings):
            findings.extend(solve_pixelated_images(image_paths, matcher))

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
            notes=notes,
        )
