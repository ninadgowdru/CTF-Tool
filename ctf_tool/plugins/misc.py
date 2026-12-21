"""Misc plugin: Brainfuck/Ook!, Bash/PowerShell deobfuscation, Braille/QR/barcode triage, and networking artifacts."""

from __future__ import annotations

import base64
import binascii
import re
import shutil
import subprocess
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin

_BF_CHARS = set("+-<>.,[]")
_PS_ENC_RE = re.compile(r"(?:-(?:e|enc|encodedcommand)\s+)([A-Za-z0-9+/=]{16,4096})", re.IGNORECASE)
_BASH_HEX_RE = re.compile(r"(?:\$'|(?:printf|echo\s+-e)\s+['\"])((?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}|[\x20-\x7e]){4,512})['\"]")
_ECHO_B64_RE = re.compile(r"""echo\s+(?:-[ne]+\s+)?['"]([A-Za-z0-9+/=]{8,1024})['"]\s*\|\s*base64\s+-d""")
_UNICODE_CP_RE = re.compile(r"(?:\bU\+[0-9a-fA-F]{2,6}\b[\s,]*){4,}")
_NMAP_PORT_RE = re.compile(r"^(\d+/(?:tcp|udp)\s+open\s+\S+.*)$", re.MULTILINE)


def run_brainfuck(program: str, max_steps: int = 100_000) -> str | None:
    """Safely execute a bounded Brainfuck program and return captured ASCII output."""
    code = [c for c in program if c in _BF_CHARS]
    if len(code) < 8:
        return None
    # Precompute matching brackets
    stack: list[int] = []
    jumps: dict[int, int] = {}
    for idx, op in enumerate(code):
        if op == "[":
            stack.append(idx)
        elif op == "]":
            if not stack:
                return None
            j = stack.pop()
            jumps[j] = idx
            jumps[idx] = j
    if stack:
        return None

    mem = bytearray(30_000)
    ptr = 0
    pc = 0
    steps = 0
    out: list[str] = []

    while pc < len(code) and steps < max_steps:
        op = code[pc]
        if op == ">":
            ptr = (ptr + 1) % 30_000
        elif op == "<":
            ptr = (ptr - 1) % 30_000
        elif op == "+":
            mem[ptr] = (mem[ptr] + 1) & 0xFF
        elif op == "-":
            mem[ptr] = (mem[ptr] - 1) & 0xFF
        elif op == ".":
            out.append(chr(mem[ptr]))
            if len(out) >= 4096:
                break
        elif op == ",":
            mem[ptr] = 0
        elif op == "[" and mem[ptr] == 0:
            pc = jumps[pc]
        elif op == "]" and mem[ptr] != 0:
            pc = jumps[pc]
        pc += 1
        steps += 1

    text = "".join(out)
    if text and sum(1 for c in text if 32 <= ord(c) <= 126 or c in "\r\n\t") / len(text) >= 0.85:
        return text
    return None


def _ook_to_brainfuck(text: str) -> str | None:
    tokens = re.findall(r"Ook[.!?]", text)
    if len(tokens) < 16 or len(tokens) % 2 != 0:
        return None
    ook_map = {
        ("Ook.", "Ook."): "+",
        ("Ook!", "Ook!"): "-",
        ("Ook.", "Ook?"): ">",
        ("Ook?", "Ook."): "<",
        ("Ook!", "Ook."): ".",
        ("Ook.", "Ook!"): ",",
        ("Ook!", "Ook?"): "[",
        ("Ook?", "Ook!"): "]",
    }
    bf = []
    for i in range(0, len(tokens), 2):
        op = ook_map.get((tokens[i], tokens[i + 1]))
        if not op:
            return None
        bf.append(op)
    return "".join(bf)


def deobfuscate_scripts(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Decode PowerShell -EncodedCommand, Bash $'\\x..' escapes, and echo|base64 -d lines."""
    findings: list[Finding] = []

    for m in _PS_ENC_RE.finditer(text):
        b64 = m.group(1)
        try:
            raw = base64.b64decode(b64 + "=" * ((4 - len(b64) % 4) % 4))
            decoded = raw.decode("utf-16-le", errors="strict")
            flags = matcher.find_flags(decoded)
            findings.append(
                Finding(
                    plugin="misc",
                    title="PowerShell -EncodedCommand decoded",
                    detail=f"[{source}] {decoded[:200]}",
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                )
            )
        except (binascii.Error, UnicodeDecodeError, ValueError):
            pass

    for m in _BASH_HEX_RE.finditer(text):
        raw_expr = m.group(1)
        if "\\x" not in raw_expr and not re.search(r"\\[0-7]{3}", raw_expr):
            continue
        def _repl_hex(hm: re.Match[str]) -> str:
            return chr(int(hm.group(1), 16))
        def _repl_oct(om: re.Match[str]) -> str:
            return chr(int(om.group(1), 8))
        decoded = re.sub(r"\\x([0-9a-fA-F]{2})", _repl_hex, raw_expr)
        decoded = re.sub(r"\\([0-7]{3})", _repl_oct, decoded)
        flags = matcher.find_flags(decoded)
        findings.append(
            Finding(
                plugin="misc",
                title="Bash ANSI-C / printf escape string decoded",
                detail=f"[{source}] {decoded[:200]}",
                confidence="high" if flags else "medium",
                flag_candidate=flags[0] if flags else None,
            )
        )

    for m in _ECHO_B64_RE.finditer(text):
        try:
            decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="ignore")
            if decoded:
                flags = matcher.find_flags(decoded)
                findings.append(
                    Finding(
                        plugin="misc",
                        title="Shell echo | base64 -d decoded",
                        detail=f"[{source}] {decoded[:200]}",
                        confidence="high" if flags else "medium",
                        flag_candidate=flags[0] if flags else None,
                    )
                )
        except (binascii.Error, ValueError):
            pass

    for m in _UNICODE_CP_RE.finditer(text):
        cps = [int(h, 16) for h in re.findall(r"U\+([0-9a-fA-F]{2,6})", m.group(0))]
        if all(9 <= cp <= 0x10FFFF for cp in cps):
            decoded = "".join(chr(cp) for cp in cps)
            flags = matcher.find_flags(decoded)
            findings.append(
                Finding(
                    plugin="misc",
                    title="Unicode codepoints decoded",
                    detail=f"[{source}] {decoded[:200]}",
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                )
            )
    return findings


def inspect_networking_and_qr(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Detect Nmap/network dumps and ASCII/Unicode QR matrix patterns."""
    findings: list[Finding] = []
    nmap_ports = _NMAP_PORT_RE.findall(text)
    if nmap_ports:
        findings.append(
            Finding(
                plugin="misc",
                title="Nmap open ports extracted",
                detail=f"[{source}] {', '.join(nmap_ports[:8])}",
                confidence="info",
                data={"ports": nmap_ports},
            )
        )

    qr_lines = [ln for ln in text.splitlines() if len(ln.strip()) >= 19 and set(ln.strip()) <= set("█▀▄▌▐░▒▓ #01")]
    if len(qr_lines) >= 15 and any(ch in text for ch in ("█", "▀", "▄", "#")):
        findings.append(
            Finding(
                plugin="misc",
                title="ASCII / Unicode QR-style matrix detected",
                detail=f"[{source}] {len(qr_lines)} rows x ~{len(qr_lines[0].strip())} cols (render to PNG or decode QR)",
                confidence="medium",
            )
        )
    return findings


def inspect_image_barcode_cli(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Run optional local `zbarimg` if installed on system PATH for QR/barcodes."""
    zbar = shutil.which("zbarimg")
    if not zbar:
        return []
    try:
        proc = subprocess.run([zbar, "--quiet", "--raw", str(path)], capture_output=True, text=True, timeout=5, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            out = proc.stdout.strip()
            flags = matcher.find_flags(out)
            return [
                Finding(
                    plugin="misc",
                    title="QR / barcode decoded via zbarimg",
                    detail=f"{path.name}: {out[:200]}",
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                    artifact_path=str(path),
                )
            ]
    except (OSError, subprocess.SubprocessError):
        pass
    return []


def decode_misc_puzzles(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Decode Braille Unicode dot-patterns, Tap-code, and QWERTY keyboard shifts."""
    findings: list[Finding] = []
    # 1. Unicode Braille Patterns U+2800..U+28FF (8-bit offset -> ASCII byte)
    braille_chars = [ch for ch in text if 0x2800 <= ord(ch) <= 0x28FF]
    if len(braille_chars) >= 8:
        raw = bytes((ord(ch) - 0x2800) & 0xFF for ch in braille_chars)
        dec = raw.decode("utf-8", errors="ignore")
        flags = matcher.find_flags(dec)
        if flags or (sum(1 for c in dec if 32 <= ord(c) <= 126) / max(1, len(dec)) >= 0.85):
            findings.append(
                Finding(
                    plugin="misc",
                    title="Braille Unicode bit-pattern decoded",
                    detail=f"[{source}] {dec[:180]}",
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                )
            )

    # 2. Tap code: pairs of 1..5 dot runs or digit pairs like '1,3 2,4'
    tap_pairs = re.findall(r"\b([1-5])[,/\-\s]([1-5])\b", text)
    if len(tap_pairs) >= 6 and len(" ".join(text.split())) <= len(tap_pairs) * 6 + 32:
        grid = "ABCDEFGHIJLMNOPQRSTUVWXYZ"  # K mapped to C traditionally; also handle standard 5x5 without K
        decoded_tap = "".join(grid[(int(r) - 1) * 5 + (int(c) - 1)] for r, c in tap_pairs)
        flags = matcher.find_flags(decoded_tap)
        findings.append(
            Finding(
                plugin="misc",
                title="Tap-code grid pairs decoded",
                detail=f"[{source}] {decoded_tap[:180]}",
                confidence="high" if flags else "medium",
                flag_candidate=flags[0] if flags else None,
            )
        )

    # 3. QWERTY right-shifted letter keys probe (1 key right -> 1 key left recovery)
    qwerty_src = "wertyuiopsdfghjklxcvbnmWERTYUIOPSDFGHJKLXCVBNM"
    qwerty_dst = "qwertyuioasdfghjkzxcvbnQWERTYUIOASDFGHJKZXCVBN"
    if not matcher.find_flags(text) and len(text.strip()) <= 512 and (any(c in text for c in ("{", "}", "_")) or len(text.strip()) >= 12):
        shifted = text.translate(str.maketrans(qwerty_src, qwerty_dst))
        q_flags = matcher.find_flags(shifted)
        if q_flags:
            findings.append(
                Finding(
                    plugin="misc",
                    title="QWERTY keyboard-shifted flag recovered",
                    detail=f"[{source}] {shifted[:180]}",
                    confidence="high",
                    flag_candidate=q_flags[0],
                )
            )
    return findings


class MiscPlugin(BasePlugin):
    """Handles esoteric languages, Linux/PowerShell scripts, QR/barcode triage, and networking logs."""

    name = "misc"
    category = "misc"
    description = "Brainfuck/Ook! interpreter, Bash/PowerShell deobfuscator, QR/barcode & Nmap artifact analyzer"
    priority = 55

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(ctx.text or ctx.artifacts)

    def run(self, ctx: ChallengeContext) -> PluginResult:
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []

        def _process_text(txt: str, src: str) -> None:
            # Brainfuck / Ook!
            bf_ratio = sum(1 for c in txt if c in _BF_CHARS) / max(1, len(txt.strip()))
            if len(txt.strip()) >= 16 and bf_ratio >= 0.7:
                bf_out = run_brainfuck(txt)
                if bf_out:
                    flags = matcher.find_flags(bf_out)
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="Brainfuck program output decoded",
                            detail=f"[{src}] {bf_out[:200]}",
                            confidence="high" if flags else "medium",
                            flag_candidate=flags[0] if flags else None,
                        )
                    )
            ook_bf = _ook_to_brainfuck(txt)
            if ook_bf:
                ook_out = run_brainfuck(ook_bf)
                if ook_out:
                    flags = matcher.find_flags(ook_out)
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="Ook! esoteric program decoded",
                            detail=f"[{src}] {ook_out[:200]}",
                            confidence="high" if flags else "medium",
                            flag_candidate=flags[0] if flags else None,
                        )
                    )

            findings.extend(deobfuscate_scripts(txt, matcher, src))
            findings.extend(inspect_networking_and_qr(txt, matcher, src))
            findings.extend(decode_misc_puzzles(txt, matcher, src))

        if ctx.text:
            _process_text(ctx.text, "inline text")

        for artifact in ctx.artifacts:
            sfx = artifact.path.suffix.lower()
            if any(fmt in artifact.magic_type for fmt in ("PNG", "JPEG", "GIF", "WebP", "BMP")):
                findings.extend(inspect_image_barcode_cli(artifact.path, matcher))
            elif artifact.size <= 512 * 1024 and (
                "text" in artifact.magic_type.lower()
                or sfx in {".txt", ".sh", ".bash", ".ps1", ".bf", ".ook", ".nmap", ".xml", ".log", ".md"}
            ):
                txt = artifact.path.read_text(encoding="utf-8", errors="ignore")
                _process_text(txt, artifact.path.name)

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
        )
