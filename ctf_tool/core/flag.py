"""Flag detection utilities supporting regex and common encoded prefixes."""

from __future__ import annotations

import base64
import re


DEFAULT_FLAG_PATTERN = r"[A-Za-z0-9_]{2,16}\{[^}\r\n]{3,128}\}"


class FlagMatcher:
    """Matches CTF flags in decoded text and detects encoded flag prefixes."""

    def __init__(
        self,
        pattern: str = DEFAULT_FLAG_PATTERN,
        prefix: str | None = None,
    ) -> None:
        if prefix and pattern == DEFAULT_FLAG_PATTERN:
            pattern = rf"{re.escape(prefix)}\{{[^}}\r\n]{{1,128}}\}}"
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
