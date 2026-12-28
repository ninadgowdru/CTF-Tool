"""Crypto plugin: recursive encoding decoder, single-byte XOR, and textbook RSA math solver."""

from __future__ import annotations

import base64
import binascii
import difflib
import importlib.util
import json
import math
import re
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import deque
from dataclasses import dataclass

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin
from ctf_tool.plugins.crypto_math import (
    solve_aes_gcm_text,
    solve_diffie_hellman_text,
    solve_ecc_text,
    solve_lfsr_known_plaintext,
    solve_mt19937_text,
    solve_python_cipher_z3,
    solve_rsa_private_key_decrypt,
    solve_substitution_cipher,
    solve_symmetric_cipher_params,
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
)

_RSA_VAR_RE = re.compile(
    r"\b(n|e|c|d|p|q|dp|dq)\b\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)",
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
    except (binascii.Error, UnicodeDecodeError):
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

    while queue:
        current, chain = queue.popleft()
        if chain:
            flags = matcher.find_flags(current)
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
                    flags = matcher.find_flags(transformed)
                    score = _english_score(transformed)
                    if flags or score >= 1.05:
                        seen.add(transformed)
                        hits.append(
                            DecodeHit(chain=[*chain, label], value=transformed, flags=flags, score=score)
                        )

        if include_classical and len(current) <= 512 and any(c.isalpha() for c in current):
            for shift in range(1, 26):
                shifted = _caesar_shift(current, shift)
                if shifted in seen:
                    continue
                flags = matcher.find_flags(shifted)
                score = _english_score(shifted)
                if flags or (shift == 13 and score >= 0.85) or score >= 1.05:
                    seen.add(shifted)
                    label = "rot13" if shift == 13 else f"caesar(-{shift})"
                    hits.append(
                        DecodeHit(chain=[*chain, label], value=shifted, flags=flags, score=score)
                    )
            alpha_count = sum(1 for c in current if c.isalpha())
            if 6 <= len(current) <= 200 and alpha_count / max(1, len(current)) >= 0.6 and (" " in current or "{" in current):
                for a_coef in (3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
                    for b_coef in range(26):
                        aff = _affine_decrypt(current, a_coef, b_coef)
                        if aff in seen:
                            continue
                        flags = matcher.find_flags(aff)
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
                flags = matcher.find_flags(rf)
                score = _english_score(rf)
                if flags or score >= 1.05:
                    seen.add(rf)
                    hits.append(
                        DecodeHit(chain=[*chain, f"railfence({rails})"], value=rf, flags=flags, score=score)
                    )

    hits.sort(key=lambda h: (bool(h.flags), h.score), reverse=True)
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


def _parse_int(token: str) -> int:
    return int(token, 16) if token.lower().startswith("0x") else int(token, 10)


def _pollard_p_minus_1(n: int, bound: int = 5000) -> tuple[int, int] | None:
    if n <= 3 or n % 2 == 0:
        return None
    a = 2
    for j in range(2, bound + 1):
        a = pow(a, j, n)
        if j % 10 == 0 or j == bound:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return g, n // g
            if g == n:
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


def _pollard_rho(n: int, max_iters: int = 40_000) -> int | None:
    """Brent-style Pollard rho to find a non-trivial factor of n."""
    if n % 2 == 0:
        return 2
    for c_add in (1, 3, 5):
        x = 2
        y = 2
        d = 1
        steps = 0
        while d == 1 and steps < max_iters:
            x = (x * x + c_add) % n
            y = (y * y + c_add) % n
            y = (y * y + c_add) % n
            d = math.gcd(abs(x - y), n)
            steps += 1
        if 1 < d < n:
            return d
    return None


def _factor_multi_small(n: int, trial_limit: int = 100_000) -> list[int] | None:
    """Factor n completely using small trial division + Pollard rho if feasible."""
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
    # Try Pollard rho recursively for remaining medium composite
    stack = [rem]
    while stack:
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
        d = _pollard_rho(cur)
        if d is None:
            return None
        stack.append(d)
        stack.append(cur // d)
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
    pem_re = re.compile(
        r"-----BEGIN (?:(?:RSA )?PUBLIC KEY|CERTIFICATE)-----(.*?)-----END (?:(?:RSA )?PUBLIC KEY|CERTIFICATE)-----",
        re.DOTALL,
    )
    keys: list[tuple[int, int]] = []
    has_crypto = importlib.util.find_spec("Crypto") is not None
    for m in pem_re.finditer(text):
        if has_crypto:
            try:
                from Crypto.PublicKey import RSA

                k_obj = RSA.import_key(m.group(0))
                if getattr(k_obj, "n", None) and getattr(k_obj, "e", None):
                    keys.append((int(k_obj.n), int(k_obj.e)))
                    continue
            except Exception:
                pass
        b64 = re.sub(r"\s+", "", m.group(1))
        try:
            der = base64.b64decode(b64)
        except (binascii.Error, ValueError):
            continue
        # Scan ASN.1 DER INTEGER (0x02) tags (also unwrap OCTET/BIT STRING sequences naturally)
        ints: list[int] = []
        pos = 0
        while pos + 2 < len(der):
            if der[pos] == 0x02:
                lb = der[pos + 1]
                pos += 2
                if lb & 0x80:
                    nlen = lb & 0x7F
                    if nlen == 0 or pos + nlen > len(der):
                        break
                    val_len = int.from_bytes(der[pos : pos + nlen], "big")
                    pos += nlen
                else:
                    val_len = lb
                if pos + val_len <= len(der) and val_len > 0:
                    val = int.from_bytes(der[pos : pos + val_len], "big")
                    if val > 0:
                        ints.append(val)
                pos += val_len
            else:
                pos += 1
        for i in range(len(ints) - 1):
            if ints[i].bit_length() >= 32 and ints[i + 1] in (3, 5, 17, 257, 65537):
                keys.append((ints[i], ints[i + 1]))
                break
        else:
            for i in range(len(ints) - 1):
                if ints[i].bit_length() >= 128 and 2 <= ints[i + 1] <= 0x1000001:
                    keys.append((ints[i], ints[i + 1]))
                    break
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
    """Attempt comprehensive RSA/Rabin attacks on parsed parameters and PEM keys."""
    vars_found: dict[str, list[int]] = {}
    for match in _RSA_VAR_RE.finditer(text):
        key = match.group(1).lower()
        val = _parse_int(match.group(2))
        vars_found.setdefault(key, []).append(val)

    numbered_re = re.compile(r"\b([nec])(\d+)\b\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)", re.IGNORECASE)
    for match in numbered_re.finditer(text):
        key = match.group(1).lower()
        val = _parse_int(match.group(3))
        vars_found.setdefault(key, []).append(val)

    verbose_re = re.compile(
        r"\b(?:(modulus)|(public\s+exponent)|(ciphertext))\b\s*(?:\([nec]\))?\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)",
        re.IGNORECASE,
    )
    for match in verbose_re.finditer(text):
        k = "n" if match.group(1) else ("e" if match.group(2) else "c")
        val = _parse_int(match.group(4))
        if val not in vars_found.get(k, []):
            vars_found.setdefault(k, []).append(val)

    for pem_n, pem_e in parse_pem_rsa_pubkeys(text):
        vars_found.setdefault("n", []).append(pem_n)
        vars_found.setdefault("e", []).append(pem_e)

    findings: list[Finding] = []
    if "c" not in vars_found:
        if "n" in vars_found:
            n_only = vars_found["n"][0]
            p_f: int | None = None
            if n_only > 2 and n_only % 2 == 0:
                p_f = 2
            elif 16 <= n_only.bit_length() <= 140:
                sym = sympy_factor_int(n_only)
                p_f = sym[0] if sym else _pollard_rho(n_only)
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
                        confidence="high" if cand else "medium",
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
            flags = matcher.find_flags(decoded)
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
            return True
        return False

    # 0. Direct d given
    if "d" in vars_found and n and n > 1:
        if record_plaintext("given private exponent d", pow(c, vars_found["d"][0], n)):
            return findings

    if not es:
        return findings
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

    # 6. Hastad's Broadcast Attack
    if 2 <= e <= 11 and len(ns) >= e and len(cs) >= e and len(set(ns[:e])) == e:
        m_hastad = _hastad_broadcast(ns, cs, e)
        if m_hastad is not None and record_plaintext(f"Hastad broadcast (e={e})", m_hastad):
            return findings

    # 7. Small e root (c + k*n)
    if 1 < e <= 17:
        k_limit = 10000 if e <= 3 else 100
        for k in range(0, k_limit):
            root, exact = _integer_nth_root(c + k * n, e)
            if exact and record_plaintext(f"small e={e} root (k={k})", root):
                return findings

    # 8. Shared prime across multiple moduli
    if len(ns) >= 2:
        for i in range(len(ns)):
            for j in range(i + 1, len(ns)):
                g = math.gcd(ns[i], ns[j])
                if 1 < g < ns[i]:
                    p = g
                    q = ns[i] // g
                    phi = (p - 1) * (q - 1)
                    if math.gcd(e, phi) == 1:
                        d = pow(e, -1, phi)
                        if record_plaintext("common GCD across moduli", pow(c, d, ns[i])):
                            return findings

    # 9. Wiener's attack for small d
    d_wiener = _wiener_attack(e, n)
    if d_wiener is not None and record_plaintext("Wiener small-d attack", pow(c, d_wiener, n)):
        return findings

    # 10. Fermat factorization for close primes (also supports power-of-2 e)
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

    # 11. Pollard's p-1
    if n.bit_length() <= 4096:
        factors = _pollard_p_minus_1(n)
        if factors:
            p, q = factors
            phi = (p - 1) * (q - 1)
            if math.gcd(e, phi) == 1:
                d = pow(e, -1, phi)
                if record_plaintext("Pollard p-1 smooth-factor attack", pow(c, d, n)):
                    return findings

    # 12. Trial division + Pollard rho (handles multi-prime RSA & medium factors)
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
                    confidence="medium",
                    flag_candidate=fls37[0] if fls37 else None,
                )
            )
        # mod 41 modular inverse (maps 1..37 -> A.._)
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
    return findings


class CryptoPlugin(BasePlugin):
    """Decodes layered encodings, Vigenere/XOR, LCG/ECDSA flaws, ECB blocks, and hardened RSA/Rabin."""

    name = "crypto"
    category = "crypto"
    description = "Layered encodings (+Zlib/ROT47/Affine/Vigenere), XOR (+crib), hardened RSA/Rabin/PEM, LCG, ECDSA, and ECB detector"
    priority = 20

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(ctx.text) or any(
            a.size <= 512 * 1024 for a in ctx.artifacts
        )

    def run(self, ctx: ChallengeContext) -> PluginResult:
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []
        notes: list[str] = []

        text_blobs: list[tuple[str, str]] = []
        binary_blobs: list[tuple[str, bytes]] = []
        if ctx.text:
            text_blobs.append(("inline text", ctx.text))

        for artifact in ctx.artifacts:
            if artifact.size > 512 * 1024:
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
                not any(k in artifact.magic_type for k in ("JPEG", "PNG", "GIF", "Bitmap", "PDF", "ZIP", "ELF", "PE/"))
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

        for source, blob in text_blobs:
            # 1. Whole-blob & line-by-line encoding pipeline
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
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title=f"Decoded via {' -> '.join(hit.chain)}",
                                detail=f"[{source}] {hit.value[:200]}",
                                confidence="high" if hit.flags else "medium",
                                flag_candidate=hit.flags[0] if hit.flags else None,
                                data={"chain": hit.chain},
                            )
                        )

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
            if not source.endswith((".py", ".sage")) and "-----BEGIN " not in blob:
                findings.extend(solve_vigenere(blob, matcher))
                findings.extend(solve_substitution_cipher(blob, matcher, source=source))
            findings.extend(solve_rsa_text(blob, matcher, allow_network=ctx.allow_network, flag_prefix=ctx.flag_prefix))
            findings.extend(solve_diffie_hellman_text(blob, matcher, source=source))
            findings.extend(solve_utf16_and_mod_ciphers(blob, matcher, flag_prefix=ctx.flag_prefix, source=source))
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
        findings.extend(solve_rsa_private_key_decrypt(text_blobs, binary_blobs, matcher))

        # 4. Cross-file correlated parameter solving (e.g., e in chal.py + n,c in output.txt)
        if len(text_blobs) >= 2:
            combined_blob = "\n".join(b for _, b in text_blobs)
            if len(combined_blob) <= 1_048_576:
                seen_details = {(f.title, f.detail) for f in findings}
                for fn in (
                    lambda t: solve_rsa_text(t, matcher, allow_network=ctx.allow_network, flag_prefix=ctx.flag_prefix),
                    lambda t: solve_diffie_hellman_text(t, matcher, source="combined"),
                    lambda t: solve_symmetric_cipher_params(t, matcher, extra_blobs=binary_blobs, source="combined"),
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

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
            notes=notes,
        )
