"""Forensics plugin: PNG chunks & LSB extraction, trailing EOF data, and PCAP inspection."""

from __future__ import annotations

import re
import struct
import zlib
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, FileArtifact, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{5,}")


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _unfilter_png_scanlines(
    raw: bytes, width: int, height: int, bpp: int
) -> bytes | None:
    stride = width * bpp
    expected = height * (1 + stride)
    if len(raw) < expected:
        return None
    out = bytearray(height * stride)
    for y in range(height):
        row_start = y * (1 + stride)
        ftype = raw[row_start]
        src = raw[row_start + 1 : row_start + 1 + stride]
        dst_start = y * stride
        prev_start = (y - 1) * stride
        for x in range(stride):
            val = src[x]
            left = out[dst_start + x - bpp] if x >= bpp else 0
            up = out[prev_start + x] if y > 0 else 0
            up_left = out[prev_start + x - bpp] if (y > 0 and x >= bpp) else 0
            if ftype == 0:
                recon = val
            elif ftype == 1:
                recon = (val + left) & 0xFF
            elif ftype == 2:
                recon = (val + up) & 0xFF
            elif ftype == 3:
                recon = (val + ((left + up) >> 1)) & 0xFF
            elif ftype == 4:
                recon = (val + _paeth(left, up, up_left)) & 0xFF
            else:
                return None
            out[dst_start + x] = recon
    return bytes(out)


def _extract_lsb_bytes(pixels: bytes, max_bytes: int = 4096) -> bytes:
    """Pack LSB of each byte in pixel stream into bytes (MSB-first per byte)."""
    limit_bits = min(len(pixels), max_bytes * 8)
    limit_bits -= limit_bits % 8
    out = bytearray()
    for i in range(0, limit_bits, 8):
        byte_val = 0
        for bit in range(8):
            byte_val = (byte_val << 1) | (pixels[i + bit] & 1)
        out.append(byte_val)
    return bytes(out)


def inspect_png(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Parse PNG chunks, metadata text chunks, trailing EOF bytes, and LSB text."""
    data = path.read_bytes()
    if not data.startswith(_PNG_SIG):
        return []

    findings: list[Finding] = []
    pos = len(_PNG_SIG)
    idat_chunks: list[bytes] = []
    width = height = bit_depth = color_type = 0
    iend_end: int | None = None

    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        chunk_start = pos + 8
        chunk_end = chunk_start + length
        if chunk_end + 4 > len(data):
            break
        chunk_data = data[chunk_start:chunk_end]
        pos = chunk_end + 4

        if ctype == b"IHDR" and len(chunk_data) == 13:
            width, height, bit_depth, color_type = struct.unpack(">IIBB", chunk_data[:10])
        elif ctype == b"IDAT":
            idat_chunks.append(chunk_data)
        elif ctype in (b"tEXt", b"iTXt", b"zTXt"):
            text = chunk_data.decode("latin-1", errors="replace").replace("\x00", ": ")
            flags = matcher.find_flags(text)
            findings.append(
                Finding(
                    plugin="forensics",
                    title=f"PNG {ctype.decode('ascii')} metadata chunk",
                    detail=f"{path.name}: {text[:220]}",
                    confidence="high" if flags else "low",
                    flag_candidate=flags[0] if flags else None,
                    artifact_path=str(path),
                )
            )
        elif ctype == b"IEND":
            iend_end = pos
            break

    if iend_end is not None and iend_end < len(data):
        trailing = data[iend_end:]
        flags = matcher.find_flags_bytes(trailing)
        preview = trailing[:120].decode("latin-1", errors="replace")
        findings.append(
            Finding(
                plugin="forensics",
                title="Trailing bytes after PNG IEND",
                detail=f"{len(trailing)} bytes appended to {path.name}: {preview!r}",
                confidence="high" if flags else "medium",
                flag_candidate=flags[0] if flags else None,
                artifact_path=str(path),
            )
        )

    # LSB check for standard 8-bit RGB (2) or RGBA (6) or Grayscale (0)
    bpp_map = {0: 1, 2: 3, 6: 4}
    if bit_depth == 8 and color_type in bpp_map and idat_chunks and width * height <= 2_000_000:
        try:
            raw_scanlines = zlib.decompress(b"".join(idat_chunks))
            pixels = _unfilter_png_scanlines(raw_scanlines, width, height, bpp_map[color_type])
            if pixels:
                lsb_bytes = _extract_lsb_bytes(pixels)
                lsb_flags = matcher.find_flags_bytes(lsb_bytes)
                if lsb_flags:
                    findings.append(
                        Finding(
                            plugin="forensics",
                            title="Flag recovered from PNG LSB plane",
                            detail=f"Found `{lsb_flags[0]}` in {path.name} pixel LSBs",
                            confidence="high",
                            flag_candidate=lsb_flags[0],
                            artifact_path=str(path),
                        )
                    )
                else:
                    ascii_runs = [
                        m.group(0).decode("ascii", errors="ignore")
                        for m in _ASCII_RUN_RE.finditer(lsb_bytes[:512])
                    ]
                    if ascii_runs:
                        findings.append(
                            Finding(
                                plugin="forensics",
                                title="Printable ASCII in PNG LSBs",
                                detail=f"{path.name}: {', '.join(ascii_runs[:5])}",
                                confidence="medium",
                                artifact_path=str(path),
                            )
                        )
        except zlib.error:
            pass

    return findings


def inspect_pcap(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Parse classic PCAP packet payloads and search for ASCII streams/flags."""
    data = path.read_bytes()
    if len(data) < 24:
        return []

    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        return []

    pos = 24
    pkt_count = 0
    ascii_snippets: list[str] = []
    flags_seen: list[str] = []

    while pos + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack(f"{endian}IIII", data[pos : pos + 16])
        pos += 16
        if incl_len > 65535 * 4 or pos + incl_len > len(data):
            break
        payload = data[pos : pos + incl_len]
        pos += incl_len
        pkt_count += 1

        for flag in matcher.find_flags_bytes(payload):
            if flag not in flags_seen:
                flags_seen.append(flag)

        for m in _ASCII_RUN_RE.finditer(payload):
            s = m.group(0).decode("ascii", errors="ignore")
            if any(k in s for k in ("HTTP/", "GET ", "POST ", "flag", "CTF", "Host:", "User-Agent:")):
                if s not in ascii_snippets and len(ascii_snippets) < 15:
                    ascii_snippets.append(s[:140])

    findings: list[Finding] = [
        Finding(
            plugin="forensics",
            title="PCAP packet summary",
            detail=f"Parsed {pkt_count} packets from {path.name}",
            confidence="info",
            artifact_path=str(path),
            data={"packet_count": pkt_count},
        )
    ]
    for flag in flags_seen:
        findings.append(
            Finding(
                plugin="forensics",
                title="Flag found in PCAP packet payload",
                detail=f"Found `{flag}` in {path.name}",
                confidence="high",
                flag_candidate=flag,
                artifact_path=str(path),
            )
        )
    if ascii_snippets:
        findings.append(
            Finding(
                plugin="forensics",
                title="Interesting PCAP ASCII payloads",
                detail=" | ".join(ascii_snippets[:6]),
                confidence="low",
                artifact_path=str(path),
            )
        )
    return findings


def inspect_eof_trailing(path: Path, artifact: FileArtifact, matcher: FlagMatcher) -> list[Finding]:
    """Check for trailing bytes after JPEG EOI or PDF %%EOF markers."""
    data = path.read_bytes()
    trailing: bytes | None = None
    marker_name = ""

    if "JPEG" in artifact.magic_type:
        idx = data.rfind(b"\xff\xd9")
        if idx != -1 and idx + 2 < len(data):
            trailing = data[idx + 2 :]
            marker_name = "JPEG EOI"
    elif "PDF" in artifact.magic_type:
        idx = data.rfind(b"%%EOF")
        if idx != -1:
            after = data[idx + 5 :].lstrip(b"\r\n ")
            if after:
                trailing = after
                marker_name = "PDF %%EOF"

    if not trailing:
        return []

    flags = matcher.find_flags_bytes(trailing)
    return [
        Finding(
            plugin="forensics",
            title=f"Trailing data after {marker_name}",
            detail=f"{len(trailing)} bytes after {marker_name} in {path.name}: {trailing[:120]!r}",
            confidence="high" if flags else "medium",
            flag_candidate=flags[0] if flags else None,
            artifact_path=str(path),
        )
    ]


class ForensicsPlugin(BasePlugin):
    """Inspects images (PNG/JPEG), PDFs, archives, and PCAP captures."""

    name = "forensics"
    category = "forensics"
    description = "PNG chunk/LSB extractor, JPEG/PDF trailing EOF check, PCAP packet payload parser"
    priority = 30

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(ctx.artifacts)

    def run(self, ctx: ChallengeContext) -> PluginResult:
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []
        for artifact in ctx.artifacts:
            if "PNG" in artifact.magic_type:
                findings.extend(inspect_png(artifact.path, matcher))
            elif "PCAP" in artifact.magic_type:
                findings.extend(inspect_pcap(artifact.path, matcher))
            elif "JPEG" in artifact.magic_type or "PDF" in artifact.magic_type:
                findings.extend(inspect_eof_trailing(artifact.path, artifact, matcher))

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
        )
