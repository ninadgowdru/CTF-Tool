"""Crypto plugin: recursive encoding decoder, single-byte XOR, and textbook RSA math solver."""

from __future__ import annotations

import base64
import binascii
import math
import re
import urllib.parse
from collections import deque
from dataclasses import dataclass

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin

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
    r"\b(n|e|c|p|q|dp|dq)\b\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)",
    re.IGNORECASE,
)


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
) -> list[DecodeHit]:
    """Run BFS decoding over common CTF encodings and Caesar shifts."""
    hits: list[DecodeHit] = []
    seen: set[str] = {initial}
    queue: deque[tuple[str, list[str]]] = deque([(initial, [])])

    decoders = (
        ("base64", _try_base64),
        ("base32", _try_base32),
        ("hex", _try_hex),
        ("binary", _try_binary),
        ("morse", _try_morse),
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

        # Check Caesar shifts on leaf/short strings containing letters
        if len(current) <= 512 and any(c.isalpha() for c in current):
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


def solve_rsa_text(text: str, matcher: FlagMatcher) -> list[Finding]:
    """Attempt standard textbook RSA attacks on parsed (n, e, c, p, q) values."""
    vars_found: dict[str, list[int]] = {}
    for match in _RSA_VAR_RE.finditer(text):
        key = match.group(1).lower()
        val = _parse_int(match.group(2))
        vars_found.setdefault(key, []).append(val)

    if "c" not in vars_found or "e" not in vars_found:
        return []

    findings: list[Finding] = []
    e = vars_found["e"][0]
    c = vars_found["c"][0]
    n = vars_found["n"][0] if "n" in vars_found else None

    def record_plaintext(method: str, m: int) -> None:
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

    # 1. Known factors p, q
    if "p" in vars_found and "q" in vars_found:
        p, q = vars_found["p"][0], vars_found["q"][0]
        n_calc = p * q
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            record_plaintext("given p and q", pow(c, d, n_calc))
            return findings

    if n is None or n <= 1:
        return findings

    # 2. Small e (c = m^e without wrap-around)
    if 1 < e <= 17:
        for k in range(0, 100):
            root, exact = _integer_nth_root(c + k * n, e)
            if exact:
                record_plaintext(f"small e={e} root (k={k})", root)
                return findings

    # 3. Shared prime across multiple moduli in input
    ns = vars_found.get("n", [])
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
                        record_plaintext("common GCD across moduli", pow(c, d, ns[i]))
                        return findings

    # 4. Wiener's attack for small d
    d_wiener = _wiener_attack(e, n)
    if d_wiener is not None:
        record_plaintext("Wiener small-d attack", pow(c, d_wiener, n))
        return findings

    # 5. Fermat factorization for close primes
    if n.bit_length() <= 4096:
        factors = _fermat_factor(n)
        if factors:
            p, q = factors
            phi = (p - 1) * (q - 1)
            if math.gcd(e, phi) == 1:
                d = pow(e, -1, phi)
                record_plaintext("Fermat close-primes factorization", pow(c, d, n))
                return findings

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


class CryptoPlugin(BasePlugin):
    """Decodes layered encodings, single-byte XOR, and weak RSA parameters."""

    name = "crypto"
    category = "crypto"
    description = "Recursive encoding decoder (Base64/32/Hex/Bin/Morse/Caesar), single-byte XOR, and textbook RSA math"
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
        if ctx.text:
            text_blobs.append(("inline text", ctx.text))

        for artifact in ctx.artifacts:
            if artifact.size > 512 * 1024:
                notes.append(f"Skipped {artifact.path.name} (>512 KB)")
                continue
            raw = artifact.path.read_bytes()
            if "text" in artifact.magic_type.lower() or _printable_ratio(
                raw.decode("latin-1")
            ) >= 0.85:
                text_blobs.append((artifact.path.name, raw.decode("utf-8", errors="ignore")))
            else:
                xor_hits = solve_single_byte_xor(raw, matcher)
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

            for cand in candidates[:40]:
                for hit in decode_pipeline(cand, matcher):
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

            # 2. Hex-encoded XOR check on short hex lines
            for line in candidates[:20]:
                cleaned = re.sub(r"\s+", "", line)
                if (
                    4 <= len(cleaned) <= 4096
                    and len(cleaned) % 2 == 0
                    and re.fullmatch(r"[0-9a-fA-F]+", cleaned)
                ):
                    xor_hits = solve_single_byte_xor(bytes.fromhex(cleaned), matcher)
                    findings.extend(xor_hits)

            # 3. RSA math checks
            findings.extend(solve_rsa_text(blob, matcher))

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
            notes=notes,
        )
