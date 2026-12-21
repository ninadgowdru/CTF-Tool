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
        stored_crc = struct.unpack(">I", data[chunk_end : chunk_end + 4])[0]
        pos = chunk_end + 4

        if ctype == b"IHDR" and len(chunk_data) == 13:
            width, height, bit_depth, color_type = struct.unpack(">IIBB", chunk_data[:10])
            calc_crc = zlib.crc32(b"IHDR" + chunk_data) & 0xFFFFFFFF
            if calc_crc != stored_crc:
                recovered: tuple[int, int] | None = None
                tail = chunk_data[8:]
                for h_cand in range(1, 4096):
                    if (zlib.crc32(b"IHDR" + struct.pack(">II", width, h_cand) + tail) & 0xFFFFFFFF) == stored_crc:
                        recovered = (width, h_cand)
                        break
                if recovered is None:
                    for w_cand in range(1, 4096):
                        if (zlib.crc32(b"IHDR" + struct.pack(">II", w_cand, height) + tail) & 0xFFFFFFFF) == stored_crc:
                            recovered = (w_cand, height)
                            break
                detail = (
                    f"{path.name} IHDR CRC mismatch (current {width}x{height}); "
                    + (f"CRC matches {recovered[0]}x{recovered[1]}!" if recovered else "could not recover dimensions in 1..4095")
                )
                findings.append(
                    Finding(
                        plugin="forensics",
                        title="PNG IHDR CRC mismatch (possible tampered dimensions)",
                        detail=detail,
                        confidence="medium" if recovered else "low",
                        artifact_path=str(path),
                        data={"stored_crc": hex(stored_crc), "recovered_size": recovered},
                    )
                )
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


def inspect_wav(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Inspect RIFF/WAVE chunks for trailing bytes and 16-bit PCM sample LSBs."""
    data = path.read_bytes()
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WAVE":
        return []
    findings: list[Finding] = []
    pos = 12
    channels = 1
    bits_per_sample = 16
    pcm_data = b""

    while pos + 8 <= len(data):
        cid = data[pos : pos + 4]
        csz = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        cstart = pos + 8
        cend = min(len(data), cstart + csz)
        chunk = data[cstart:cend]
        if cid == b"fmt " and len(chunk) >= 16:
            _, channels, _, _, _, bits_per_sample = struct.unpack("<HHIIHH", chunk[:16])
        elif cid == b"data":
            pcm_data = chunk
        pos = cstart + csz + (csz & 1)

    if pos < len(data):
        trailing = data[pos:]
        flags = matcher.find_flags_bytes(trailing)
        findings.append(
            Finding(
                plugin="forensics",
                title="Trailing bytes after WAV RIFF chunks",
                detail=f"{len(trailing)} trailing bytes in {path.name}: {trailing[:120]!r}",
                confidence="high" if flags else "medium",
                flag_candidate=flags[0] if flags else None,
                artifact_path=str(path),
            )
        )

    if bits_per_sample == 16 and len(pcm_data) >= 64:
        sample_count = min(len(pcm_data) // 2, 32768)
        samples = struct.unpack(f"<{sample_count}h", pcm_data[: sample_count * 2])
        lsb_bytes = _extract_lsb_bytes(bytes(s & 1 for s in samples))
        flags = matcher.find_flags_bytes(lsb_bytes)
        if flags:
            findings.append(
                Finding(
                    plugin="forensics",
                    title="Flag recovered from WAV PCM LSBs",
                    detail=f"Found `{flags[0]}` in {path.name} ({channels}ch {bits_per_sample}-bit)",
                    confidence="high",
                    flag_candidate=flags[0],
                    artifact_path=str(path),
                )
            )
    return findings


def inspect_gif(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Extract GIF comment extensions and check trailing data after GIF trailer."""
    data = path.read_bytes()
    if not (data.startswith(b"GIF87a") or data.startswith(b"GIF89a")):
        return []
    findings: list[Finding] = []

    idx = 0
    while True:
        idx = data.find(b"\x21\xfe", idx)
        if idx == -1 or idx + 3 >= len(data):
            break
        p = idx + 2
        chunks: list[bytes] = []
        while p < len(data):
            sub_len = data[p]
            p += 1
            if sub_len == 0 or p + sub_len > len(data):
                break
            chunks.append(data[p : p + sub_len])
            p += sub_len
        if chunks:
            comment = b"".join(chunks).decode("latin-1", errors="replace")
            flags = matcher.find_flags(comment)
            findings.append(
                Finding(
                    plugin="forensics",
                    title="GIF comment extension",
                    detail=f"{path.name}: {comment[:180]}",
                    confidence="high" if flags else "low",
                    flag_candidate=flags[0] if flags else None,
                    artifact_path=str(path),
                )
            )
        idx = p

    trailer = data.rfind(b"\x3b")
    if trailer != -1 and trailer + 1 < len(data):
        trailing = data[trailer + 1 :]
        if len(trailing) > 2:
            flags = matcher.find_flags_bytes(trailing)
            findings.append(
                Finding(
                    plugin="forensics",
                    title="Trailing data after GIF trailer",
                    detail=f"{len(trailing)} bytes after 0x3b in {path.name}",
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                    artifact_path=str(path),
                )
            )
    return findings


def inspect_pcapng(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Parse PCAPNG blocks (Enhanced Packet Blocks) for flags and ASCII payloads."""
    data = path.read_bytes()
    if len(data) < 28 or data[:4] != b"\x0a\x0d\x0d\x0a":
        return []
    pos = 0
    pkt_count = 0
    flags_seen: list[str] = []
    snippets: list[str] = []

    while pos + 12 <= len(data):
        btype, blen = struct.unpack("<II", data[pos : pos + 8])
        if blen < 12 or pos + blen > len(data):
            break
        body = data[pos + 8 : pos + blen - 4]
        pos += blen
        if btype == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
            cap_len = struct.unpack("<I", body[12:16])[0]
            pkt_data = body[20 : 20 + min(cap_len, len(body) - 20)]
            pkt_count += 1
            for flag in matcher.find_flags_bytes(pkt_data):
                if flag not in flags_seen:
                    flags_seen.append(flag)
            for m in _ASCII_RUN_RE.finditer(pkt_data):
                s = m.group(0).decode("ascii", errors="ignore")
                if any(k in s for k in ("HTTP/", "GET ", "POST ", "flag", "CTF", "Host:")):
                    if s not in snippets and len(snippets) < 12:
                        snippets.append(s[:140])

    findings: list[Finding] = [
        Finding(
            plugin="forensics",
            title="PCAPNG packet summary",
            detail=f"Parsed {pkt_count} Enhanced Packet Blocks from {path.name}",
            confidence="info",
            artifact_path=str(path),
        )
    ]
    for flag in flags_seen:
        findings.append(
            Finding(
                plugin="forensics",
                title="Flag found in PCAPNG packet",
                detail=f"Found `{flag}` in {path.name}",
                confidence="high",
                flag_candidate=flag,
                artifact_path=str(path),
            )
        )
    if snippets:
        findings.append(
            Finding(
                plugin="forensics",
                title="Interesting PCAPNG ASCII payloads",
                detail=" | ".join(snippets[:6]),
                confidence="low",
                artifact_path=str(path),
            )
        )
    return findings


class ForensicsPlugin(BasePlugin):
    """Inspects images (PNG/JPEG/GIF), PDFs, WAV audio, archives, and PCAP/PCAPNG captures."""

    name = "forensics"
    category = "forensics"
    description = "PNG chunk/IHDR-CRC/LSB extractor, WAV/GIF/JPEG/PDF forensics, PCAP/PCAPNG parser"
    priority = 30

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(ctx.artifacts)

    def run(self, ctx: ChallengeContext) -> PluginResult:
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []
        for artifact in ctx.artifacts:
            if "PNG" in artifact.magic_type:
                findings.extend(inspect_png(artifact.path, matcher))
            elif "PCAPNG" in artifact.magic_type:
                findings.extend(inspect_pcapng(artifact.path, matcher))
            elif "PCAP" in artifact.magic_type:
                findings.extend(inspect_pcap(artifact.path, matcher))
            elif "WAV" in artifact.magic_type:
                findings.extend(inspect_wav(artifact.path, matcher))
            elif "GIF" in artifact.magic_type:
                findings.extend(inspect_gif(artifact.path, matcher))
            elif "JPEG" in artifact.magic_type or "PDF" in artifact.magic_type:
                findings.extend(inspect_eof_trailing(artifact.path, artifact, matcher))

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
        )
