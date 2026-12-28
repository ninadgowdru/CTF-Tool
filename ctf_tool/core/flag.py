"""Flag detection utilities supporting regex and common encoded prefixes."""

from __future__ import annotations

import base64
import re


DEFAULT_FLAG_PATTERN = r"[A-Za-z0-9_]{2,16}\{[\x20-\x7c\x7e]{3,128}\}"

KNOWN_CTF_PREFIXES: frozenset[str] = frozenset(
    {
        "academy",
        "picoctf",
        "pico",
        "ctf",
        "flag",
        "htb",
        "thm",
        "corctf",
        "csawctf",
        "csaw",
        "utctf",
        "wctf",
        "actf",
        "ductf",
        "uiuctf",
        "seccon",
        "dice",
        "hxp",
        "litctf",
        "bctf",
        "cyber",
        "tjctf",
        "hsctf",
        "umbc",
        "nactf",
        "ictf",
        "key",
        "pass",
        "secret",
    }
)


def _caesar_str(s: str, shift: int) -> str:
    out: list[str] = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def is_ciphered_known_prefix(prefix: str) -> bool:
    """Return True if prefix is not known itself, yet Caesar/Atbash-transforms to a known CTF prefix."""
    low = prefix.lower()
    if low in KNOWN_CTF_PREFIXES or not prefix.isalpha() or len(prefix) < 3:
        return False
    for k in range(1, 26):
        if _caesar_str(low, k) in KNOWN_CTF_PREFIXES:
            return True
    atbash = "".join(chr(122 - (ord(c) - 97)) for c in low if "a" <= c <= "z")
    return atbash in KNOWN_CTF_PREFIXES


def detect_prompt_flag_prefix(text: str | None) -> str | None:
    """Extract an explicitly requested flag wrapper prefix from challenge prompt text."""
    if not text:
        return None
    m = re.search(
        r"(?:wrap|enclose|format|submit)[^.\n\r]{0,80}?\b([A-Za-z0-9_]{2,16})\{",
        text,
        re.IGNORECASE,
    )
    if m:
        return m.group(1)
    m2 = re.search(r"\b([A-Za-z0-9_]{2,16})\{(?:flag|phrase|decrypted_message|example|<[^>]+>|\.\.\.)\}", text, re.IGNORECASE)
    if m2:
        return m2.group(1)
    return None


class FlagMatcher:
    """Matches CTF flags in decoded text and detects encoded flag prefixes."""

    def __init__(
        self,
        pattern: str = DEFAULT_FLAG_PATTERN,
        prefix: str | None = None,
    ) -> None:
        if prefix and pattern == DEFAULT_FLAG_PATTERN:
            pattern = rf"{re.escape(prefix)}\{{[\x20-\x7c\x7e]{{1,128}}\}}"
        self.pattern = pattern
        self.prefix = prefix
        self._regex = re.compile(pattern)

    def find_flags(self, text: str) -> list[str]:
        """Return unique flag matches in order of appearance."""
        if not text:
            return []
        seen: set[str] = set()
        matches: list[str] = []
        for match in self._regex.finditer(text):
            val = match.group(0)
            if val not in seen:
                seen.add(val)
                matches.append(val)
        return matches

    def find_flags_bytes(self, data: bytes) -> list[str]:
        """Decode bytes permissively and extract matching flags."""
        if not data:
            return []
        text = data.decode("latin-1", errors="ignore")
        return self.find_flags(text)

    def encoded_prefix_hints(self) -> dict[str, str]:
        """Return hex and base64 prefixes for the configured flag prefix (if given)."""
        if not self.prefix:
            return {}
        raw = f"{self.prefix}{{".encode("utf-8")
        b64 = base64.b64encode(raw).decode("ascii").rstrip("=")
        # Base64 aligns in 3-byte chunks; keep safe prefix characters
        b64_safe = b64[: max(4, (len(raw) // 3) * 4)]
        return {
            "hex": raw.hex(),
            "base64_prefix": b64_safe,
        }
