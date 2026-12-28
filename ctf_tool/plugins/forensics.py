"""Forensics plugin: PNG chunks & LSB extraction, trailing EOF data, and PCAP inspection."""

from __future__ import annotations

import base64
import importlib.util
import io
import re
import sqlite3
import struct
import zipfile
import zlib
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, FileArtifact, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin
from ctf_tool.plugins.forensics_recovery import (
    analyze_wav_dtmf_spectrum,
    extract_fat_filesystem,
    inspect_disk_stream_and_ext,
    inspect_git_objects_raw,
    inspect_pdf_streams,
    run_volatility3_optional,
)

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{5,}")

_USB_HID_NORMAL = {
    0x04: "a", 0x05: "b", 0x06: "c", 0x07: "d", 0x08: "e", 0x09: "f",
    0x0A: "g", 0x0B: "h", 0x0C: "i", 0x0D: "j", 0x0E: "k", 0x0F: "l",
    0x10: "m", 0x11: "n", 0x12: "o", 0x13: "p", 0x14: "q", 0x15: "r",
    0x16: "s", 0x17: "t", 0x18: "u", 0x19: "v", 0x1A: "w", 0x1B: "x",
    0x1C: "y", 0x1D: "z", 0x1E: "1", 0x1F: "2", 0x20: "3", 0x21: "4",
    0x22: "5", 0x23: "6", 0x24: "7", 0x25: "8", 0x26: "9", 0x27: "0",
    0x2C: " ", 0x2D: "-", 0x2E: "=", 0x2F: "[", 0x30: "]", 0x31: "\\",
    0x33: ";", 0x34: "'", 0x36: ",", 0x37: ".", 0x38: "/",
}

_USB_HID_SHIFT = {
    0x1E: "!", 0x1F: "@", 0x20: "#", 0x21: "$", 0x22: "%", 0x23: "^",
    0x24: "&", 0x25: "*", 0x26: "(", 0x27: ")", 0x2D: "_", 0x2E: "+",
    0x2F: "{", 0x30: "}", 0x31: "|", 0x33: ":", 0x34: '"', 0x36: "<",
    0x37: ">", 0x38: "?",
}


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


def _parse_dns_qname(udp_payload: bytes) -> str | None:
    if len(udp_payload) < 17:
        return None
    flags = struct.unpack(">H", udp_payload[2:4])[0]
    qdcount = struct.unpack(">H", udp_payload[4:6])[0]
    if (flags & 0x8000) != 0 or qdcount == 0 or qdcount > 4:
        return None
    pos = 12
    labels: list[str] = []
    while pos < len(udp_payload):
        ln = udp_payload[pos]
        pos += 1
        if ln == 0:
            break
        if ln > 63 or pos + ln > len(udp_payload):
            return None
        labels.append(udp_payload[pos : pos + ln].decode("ascii", errors="ignore"))
        pos += ln
    return ".".join(labels) if labels else None


def _analyze_packet_stream(
    packets: list[bytes],
    linktype: int,
    path: Path,
    matcher: FlagMatcher,
    label: str,
) -> list[Finding]:
    """Extract flags, DNS exfil queries, ICMP payloads, HTTP snippets, and USB HID keystrokes."""
    ascii_snippets: list[str] = []
    flags_seen: list[str] = []
    dns_queries: list[str] = []
    icmp_chunks: list[bytes] = []
    udp_other_chunks: list[bytes] = []
    tcp_flows: dict[tuple[bytes, int, bytes, int], list[tuple[int, bytes]]] = {}
    hid_chars: list[str] = []

    for pkt in packets:
        for flag in matcher.find_flags_bytes(pkt):
            if flag not in flags_seen:
                flags_seen.append(flag)

        for m in _ASCII_RUN_RE.finditer(pkt):
            s = m.group(0).decode("ascii", errors="ignore")
            if any(k in s for k in ("HTTP/", "GET ", "POST ", "flag", "CTF", "Host:", "User-Agent:")):
                if s not in ascii_snippets and len(ascii_snippets) < 15:
                    ascii_snippets.append(s[:140])

        # Ethernet (1) -> IPv4 (0x0800) or IPv6 (0x86dd)
        if linktype == 1 and len(pkt) >= 34:
            ip_off: int | None = None
            proto: int | None = None
            src_ip = b""
            dst_ip = b""
            if pkt[12:14] == b"\x08\x00":
                ihl = (pkt[14] & 0x0F) * 4
                proto = pkt[23]
                src_ip = pkt[26:30]
                dst_ip = pkt[30:34]
                ip_off = 14 + ihl
            elif pkt[12:14] == b"\x86\xdd" and len(pkt) >= 54:
                proto = pkt[20]
                src_ip = pkt[22:38]
                dst_ip = pkt[38:54]
                ip_off = 54

            if ip_off is not None and proto == 1 and ip_off + 8 < len(pkt):  # ICMP Echo
                if pkt[ip_off] in (0, 8):
                    icmp_chunks.append(pkt[ip_off + 8 :])
            elif ip_off is not None and proto == 17 and ip_off + 8 < len(pkt):  # UDP
                sport, dport = struct.unpack(">HH", pkt[ip_off : ip_off + 4])
                udp_payload = pkt[ip_off + 8 :]
                if dport == 53 or sport == 53:
                    qname = _parse_dns_qname(udp_payload)
                    if qname and qname not in dns_queries and len(dns_queries) < 60:
                        dns_queries.append(qname)
                elif udp_payload and len(udp_other_chunks) < 2000:
                    udp_other_chunks.append(udp_payload)
            elif ip_off is not None and proto == 6 and ip_off + 20 <= len(pkt):  # TCP
                sport, dport, seq_num = struct.unpack(">HHI", pkt[ip_off : ip_off + 8])
                data_off = ((pkt[ip_off + 12] >> 4) & 0x0F) * 4
                if data_off >= 20 and ip_off + data_off < len(pkt):
                    tcp_payload = pkt[ip_off + data_off :]
                    if tcp_payload:
                        flow_key = (src_ip, sport, dst_ip, dport)
                        segs = tcp_flows.setdefault(flow_key, [])
                        if len(segs) < 5000:
                            segs.append((seq_num, tcp_payload))

        # USB HID 8-byte keyboard report (USBPcap / Linux USB linktypes or 27/64-byte URB + 8-byte HID)
        if linktype in (189, 220, 249) and len(pkt) >= 8:
            rep = pkt[-8:]
            mod, resv, kc = rep[0], rep[1], rep[2]
            if resv == 0 and kc in _USB_HID_NORMAL:
                ch = _USB_HID_SHIFT.get(kc, _USB_HID_NORMAL[kc]) if (mod & 0x22) else _USB_HID_NORMAL[kc]
                hid_chars.append(ch.upper() if ("a" <= ch <= "z" and (mod & 0x22)) else ch)

    findings: list[Finding] = [
        Finding(
            plugin="forensics",
            title=f"{label} packet summary",
            detail=f"Parsed {len(packets)} packets from {path.name}",
            confidence="info",
            artifact_path=str(path),
            data={"packet_count": len(packets), "linktype": linktype},
        )
    ]

    for flag in flags_seen:
        findings.append(
            Finding(
                plugin="forensics",
                title=f"Flag found in {label} packet payload",
                detail=f"Found `{flag}` in {path.name}",
                confidence="high",
                flag_candidate=flag,
                artifact_path=str(path),
            )
        )

    if dns_queries:
        # Check if leftmost DNS labels form hex-encoded data
        left_labels = [q.split(".", 1)[0] for q in dns_queries]
        hex_joined = "".join(lbl for lbl in left_labels if re.fullmatch(r"[0-9a-fA-F]{2,63}", lbl))
        if len(hex_joined) >= 8 and len(hex_joined) % 2 == 0:
            try:
                decoded = bytes.fromhex(hex_joined).decode("utf-8", errors="ignore")
                d_flags = matcher.find_flags(decoded)
                findings.append(
                    Finding(
                        plugin="forensics",
                        title="DNS hex subdomain exfiltration decoded",
                        detail=f"{path.name}: {decoded[:180]}",
                        confidence="high" if d_flags else "medium",
                        flag_candidate=d_flags[0] if d_flags else None,
                        artifact_path=str(path),
                    )
                )
            except ValueError:
                pass
        findings.append(
            Finding(
                plugin="forensics",
                title="DNS queries extracted",
                detail=", ".join(dns_queries[:8]),
                confidence="info",
                artifact_path=str(path),
                data={"dns_queries": dns_queries},
            )
        )

    if icmp_chunks:
        joined_icmp = b"".join(icmp_chunks)
        for flag in matcher.find_flags_bytes(joined_icmp):
            if flag not in flags_seen:
                findings.append(
                    Finding(
                        plugin="forensics",
                        title="Flag reconstructed from ICMP Echo stream",
                        detail=f"Found `{flag}` in {path.name}",
                        confidence="high",
                        flag_candidate=flag,
                        artifact_path=str(path),
                    )
                )

    if len(hid_chars) >= 4:
        typed = "".join(hid_chars)
        h_flags = matcher.find_flags(typed)
        findings.append(
            Finding(
                plugin="forensics",
                title="USB HID keyboard keystrokes decoded",
                detail=f"{path.name}: {typed[:180]}",
                confidence="high" if h_flags else "medium",
                flag_candidate=h_flags[0] if h_flags else None,
                artifact_path=str(path),
            )
        )

    if ascii_snippets:
        findings.append(
            Finding(
                plugin="forensics",
                title=f"Interesting {label} ASCII payloads",
                detail=" | ".join(ascii_snippets[:6]),
                confidence="low",
                artifact_path=str(path),
            )
        )

    # Stateful sequence-ordered TCP stream reassembly & inner HTTP/gzip/Base64/ZIP inspection
    reassembled_count = 0
    for flow_key, segs in list(tcp_flows.items())[:80]:
        segs.sort(key=lambda item: item[0])
        buf = bytearray()
        next_seq: int | None = None
        for seq_num, seg_data in segs:
            if next_seq is None:
                buf.extend(seg_data)
                next_seq = seq_num + len(seg_data)
            elif seq_num >= next_seq:
                buf.extend(seg_data)
                next_seq = seq_num + len(seg_data)
            elif seq_num + len(seg_data) > next_seq:
                overlap = next_seq - seq_num
                buf.extend(seg_data[overlap:])
                next_seq = seq_num + len(seg_data)
            if len(buf) >= 4_194_304:
                break
        if not buf:
            continue
        reassembled_count += 1
        stream_bytes = bytes(buf)
        stream_sources: list[tuple[str, bytes]] = [(f"TCP {flow_key[1]}->{flow_key[3]}", stream_bytes)]

        # Decompress embedded gzip streams inside HTTP/TCP payloads
        gz_pos = stream_bytes.find(b"\x1f\x8b\x08")
        if 0 <= gz_pos <= len(stream_bytes) - 10:
            try:
                dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                gunzipped = dec.decompress(stream_bytes[gz_pos : gz_pos + 2_097_152], 4_194_304)
                if gunzipped:
                    stream_sources.append((f"HTTP/TCP gzip ({flow_key[1]}->{flow_key[3]})", gunzipped))
            except zlib.error:
                pass

        # Decode base64 runs inside reassembled stream
        for b64_m in re.finditer(rb"[A-Za-z0-9+/]{24,}={0,2}", stream_bytes[:131_072]):
            try:
                b64_raw = base64.b64decode(b64_m.group(0))
                if b64_raw:
                    stream_sources.append((f"TCP Base64 ({flow_key[1]}->{flow_key[3]})", b64_raw))
            except Exception:
                pass

        # Check embedded ZIP archive transmitted over TCP/HTTP
        zip_pos = stream_bytes.find(b"PK\x03\x04")
        if zip_pos >= 0:
            try:
                with zipfile.ZipFile(io.BytesIO(stream_bytes[zip_pos : zip_pos + 2_097_152])) as zf:
                    for zin in zf.infolist()[:12]:
                        if not zin.is_dir() and 0 < zin.file_size <= 262_144 and not (zin.flag_bits & 0x1):
                            stream_sources.append((f"TCP ZIP ({zin.filename})", zf.read(zin.filename)))
            except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
                pass

        for src_lbl, payload in stream_sources:
            for fl in matcher.find_flags_bytes(payload):
                if fl not in flags_seen:
                    flags_seen.append(fl)
                    findings.append(
                        Finding(
                            plugin="forensics",
                            title=f"Flag reconstructed in {src_lbl}",
                            detail=f"{path.name}: `{fl}`",
                            confidence="high",
                            flag_candidate=fl,
                            artifact_path=str(path),
                        )
                    )

    if udp_other_chunks:
        joined_udp = b"".join(udp_other_chunks[:2000])
        for fl in matcher.find_flags_bytes(joined_udp):
            if fl not in flags_seen:
                flags_seen.append(fl)
                findings.append(
                    Finding(
                        plugin="forensics",
                        title=f"Flag reconstructed across {label} UDP payloads",
                        detail=f"{path.name}: `{fl}`",
                        confidence="high",
                        flag_candidate=fl,
                        artifact_path=str(path),
                    )
                )

    if reassembled_count:
        findings.append(
            Finding(
                plugin="forensics",
                title=f"{label} TCP streams reassembled",
                detail=f"{path.name}: reassembled {reassembled_count} TCP stream(s)",
                confidence="info",
                artifact_path=str(path),
                data={"tcp_streams": reassembled_count},
            )
        )
    return findings


def inspect_pcap(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Parse classic PCAP packet payloads (Ethernet, DNS, ICMP, HTTP, USB HID)."""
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

    linktype = struct.unpack(f"{endian}I", data[20:24])[0]
    pos = 24
    packets: list[bytes] = []
    while pos + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack(f"{endian}IIII", data[pos : pos + 16])
        pos += 16
        if incl_len > 65535 * 4 or pos + incl_len > len(data):
            break
        packets.append(data[pos : pos + incl_len])
        pos += incl_len
    return _analyze_packet_stream(packets, linktype, path, matcher, "PCAP")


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
    sample_rate = 44100
    bits_per_sample = 16
    pcm_data = b""

    while pos + 8 <= len(data):
        cid = data[pos : pos + 4]
        csz = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
        cstart = pos + 8
        cend = min(len(data), cstart + csz)
        chunk = data[cstart:cend]
        if cid == b"fmt " and len(chunk) >= 16:
            _, channels, sample_rate, _, _, bits_per_sample = struct.unpack("<HHIIHH", chunk[:16])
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
    if pcm_data:
        findings.extend(analyze_wav_dtmf_spectrum(pcm_data, sample_rate, channels, bits_per_sample, path.name))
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
    """Parse PCAPNG blocks (Interface Description + Enhanced Packet Blocks)."""
    data = path.read_bytes()
    has_shb = len(data) >= 28 and data[:4] == b"\x0a\x0d\x0d\x0a"
    tampered_shb = (
        len(data) >= 28
        and not has_shb
        and data[8:12] in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d")
    )
    if not (has_shb or tampered_shb):
        return []
    findings: list[Finding] = []
    if tampered_shb:
        findings.append(
            Finding(
                plugin="forensics",
                title="Tampered PCAPNG Section Header magic detected",
                detail=f"{path.name}: expected SHB 0x0a0d0d0a, got 0x{data[:4].hex()} with valid byte-order magic",
                confidence="medium",
                artifact_path=str(path),
            )
        )
    endian = "<" if data[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    pos = 0
    linktype = 1
    packets: list[bytes] = []

    while pos + 12 <= len(data):
        btype, blen = struct.unpack(f"{endian}II", data[pos : pos + 8])
        if blen < 12 or pos + blen > len(data):
            break
        body = data[pos + 8 : pos + blen - 4]
        pos += blen
        if btype == 0x00000001 and len(body) >= 2:  # Interface Description Block
            linktype = struct.unpack(f"{endian}H", body[:2])[0]
        elif btype == 0x00000003 and len(body) >= 4:  # Simple Packet Block
            packets.append(body[4:])
        elif btype == 0x00000006 and len(body) >= 20:  # Enhanced Packet Block
            cap_len = struct.unpack(f"{endian}I", body[12:16])[0]
            packets.append(body[20 : 20 + min(cap_len, len(body) - 20)])

    findings.extend(_analyze_packet_stream(packets, linktype, path, matcher, "PCAPNG"))
    for fl in matcher.find_flags_bytes(data):
        findings.append(
            Finding(
                plugin="forensics",
                title="Flag match inside PCAPNG capture bytes",
                detail=f"{path.name}: `{fl}`",
                confidence="high",
                flag_candidate=fl,
                artifact_path=str(path),
            )
        )
    return findings


def inspect_bmp_lsb(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Extract LSB bitstream from uncompressed BMP image pixel bytes."""
    data = path.read_bytes()
    if len(data) < 54 or not data.startswith(b"BM"):
        return []
    pix_off = struct.unpack("<I", data[10:14])[0]
    bpp = struct.unpack("<H", data[28:30])[0]
    if bpp not in (8, 24, 32) or pix_off >= len(data):
        return []
    lsb = _extract_lsb_bytes(data[pix_off:])
    flags = matcher.find_flags_bytes(lsb)
    if flags:
        return [
            Finding(
                plugin="forensics",
                title="Flag recovered from BMP LSB plane",
                detail=f"Found `{flags[0]}` in {path.name}",
                confidence="high",
                flag_candidate=flags[0],
                artifact_path=str(path),
            )
        ]
    return []


def inspect_text_stego(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Detect zero-width Unicode steganography and trailing whitespace (SNOW) bits."""
    findings: list[Finding] = []
    zw_bits = "".join("0" if ch == "\u200b" else ("1" if ch == "\u200c" else "") for ch in text)
    if len(zw_bits) >= 24:
        raw = bytes(int(zw_bits[i : i + 8], 2) for i in range(0, len(zw_bits) - (len(zw_bits) % 8), 8))
        dec = raw.decode("utf-8", errors="ignore")
        flags = matcher.find_flags(dec)
        if flags or sum(1 for c in dec if 32 <= ord(c) <= 126) / max(1, len(dec)) >= 0.8:
            findings.append(
                Finding(
                    plugin="forensics",
                    title="Zero-width Unicode steganography decoded",
                    detail=f"[{source}] {dec[:180]}",
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                )
            )

    ws_bits = []
    for line in text.splitlines():
        trail = line[len(line.rstrip(" \t")) :]
        for ch in trail:
            if ch in (" ", "\t"):
                ws_bits.append("0" if ch == " " else "1")
    if len(ws_bits) >= 32:
        joined = "".join(ws_bits)
        raw_ws = bytes(int(joined[i : i + 8], 2) for i in range(0, len(joined) - (len(joined) % 8), 8))
        dec_ws = raw_ws.decode("utf-8", errors="ignore")
        flags_ws = matcher.find_flags(dec_ws)
        if flags_ws:
            findings.append(
                Finding(
                    plugin="forensics",
                    title="Whitespace (SNOW) steganography decoded",
                    detail=f"[{source}] {dec_ws[:180]}",
                    confidence="high",
                    flag_candidate=flags_ws[0],
                )
            )
    return findings


def inspect_carved_embedded(path: Path, artifact: FileArtifact, matcher: FlagMatcher, carve_dir: Path | None = None) -> list[Finding]:
    """Inspect embedded ZIP/PNG signatures inside carrier files and optionally carve them to disk."""
    if not artifact.embedded_signatures:
        return []
    data = path.read_bytes()
    findings: list[Finding] = []
    for off, sig in artifact.embedded_signatures[:5]:
        blob = data[off:]
        if carve_dir:
            carve_dir.mkdir(parents=True, exist_ok=True)
            out_file = carve_dir / f"{path.stem}_0x{off:x}.{sig.lower()}"
            out_file.write_bytes(blob)
        if sig == "ZIP":
            try:
                with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
                    names = zf.namelist()
                    findings.append(
                        Finding(
                            plugin="forensics",
                            title=f"Carved embedded ZIP at 0x{off:x}",
                            detail=f"{path.name}: entries={names[:10]}",
                            confidence="medium",
                            artifact_path=str(path),
                        )
                    )
                    for name in names[:10]:
                        info = zf.getinfo(name)
                        if not info.is_dir() and not (info.flag_bits & 0x1) and info.file_size <= 65_536:
                            for fl in matcher.find_flags_bytes(zf.read(name)):
                                findings.append(
                                    Finding(
                                        plugin="forensics",
                                        title=f"Flag recovered from carved ZIP ({name})",
                                        detail=f"`{fl}`",
                                        confidence="high",
                                        flag_candidate=fl,
                                        artifact_path=str(path),
                                    )
                                )
            except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
                pass
    return findings


def inspect_corrupted_zip(path: Path, artifact: FileArtifact, matcher: FlagMatcher) -> list[Finding]:
    """Manually parse local PK\\x03\\x04 headers when standard zipfile raises errors."""
    raw_entries = artifact.metadata.get("zip_raw_entries")
    if not raw_entries:
        return []
    data = path.read_bytes()
    findings: list[Finding] = []
    extracted_names: list[str] = []
    for entry in raw_entries[:30]:
        off = int(entry["offset"])
        nlen_hdr = struct.unpack("<HH", data[off + 26 : off + 30])
        payload_start = off + 30 + nlen_hdr[0] + nlen_hdr[1]
        csize = int(entry["compressed"])
        method = int(entry["method"])
        name = str(entry["name"])
        extracted_names.append(name)
        if csize <= 0 or payload_start + csize > len(data):
            continue
        comp = data[payload_start : payload_start + csize]
        plain: bytes | None = None
        if method == 0:
            plain = comp
        elif method == 8:
            try:
                plain = zlib.decompress(comp, -15)
            except zlib.error:
                plain = None
        if plain is not None:
            for fl in matcher.find_flags_bytes(plain):
                findings.append(
                    Finding(
                        plugin="forensics",
                        title=f"Flag recovered from raw ZIP local header ({name})",
                        detail=f"{path.name}: `{fl}`",
                        confidence="high",
                        flag_candidate=fl,
                        artifact_path=str(path),
                    )
                )
    if extracted_names:
        findings.append(
            Finding(
                plugin="forensics",
                title="Raw ZIP local-header recovery scan",
                detail=f"{path.name}: parsed {len(extracted_names)} local header(s): {extracted_names[:10]}",
                confidence="info",
                artifact_path=str(path),
            )
        )
    return findings


def inspect_image_bitplanes_pil(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Use Pillow to scan individual RGB/RGBA LSB bit-planes (LSB/MSB) for hidden flags/archives."""
    if importlib.util.find_spec("PIL") is None:
        return []
    try:
        from PIL import Image
    except Exception:
        return []

    findings: list[Finding] = []
    seen_flags: set[str] = set()
    try:
        with Image.open(path) as img:
            if "A" in img.getbands() or "transparency" in img.info:
                rgb_img = img.convert("RGBA")
            else:
                rgb_img = img.convert("RGB")
            w, h = rgb_img.size
            if w * h > 4_000_000:
                return []
            raw_pixels = rgb_img.tobytes()
            n_ch = len(rgb_img.getbands())
    except Exception:
        return []

    max_sample = min(len(raw_pixels), 256 * 1024)
    sample = raw_pixels[:max_sample]

    channels_to_scan: list[tuple[str, bytes]] = [("RGB_interleaved", sample)]
    for ch_idx in range(n_ch):
        ch_bytes = sample[ch_idx::n_ch]
        channels_to_scan.append((f"ch{ch_idx}", ch_bytes))

    for ch_name, ch_bytes in channels_to_scan:
        if len(ch_bytes) < 64:
            continue
        for bit_pos in (0, 1):
            bits = [(b >> bit_pos) & 1 for b in ch_bytes[:16384]]
            for msb_first in (True, False):
                packed = bytearray(len(bits) // 8)
                for i in range(0, len(bits) - 7, 8):
                    val = 0
                    for j in range(8):
                        if msb_first:
                            val = (val << 1) | bits[i + j]
                        else:
                            val |= bits[i + j] << j
                    packed[i // 8] = val
                blob = bytes(packed)
                for fl in matcher.find_flags_bytes(blob):
                    if fl not in seen_flags:
                        seen_flags.add(fl)
                        findings.append(
                            Finding(
                                plugin="forensics",
                                title=f"Pillow bit-plane stego flag ({ch_name} bit{bit_pos})",
                                detail=f"{path.name}: `{fl}`",
                                confidence="high",
                                flag_candidate=fl,
                                artifact_path=str(path),
                            )
                        )
                        return findings
    return findings


def inspect_mp4_atoms(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Inspect ISO-BMFF (.mp4/.m4v/.mov) boxes (`udta`/`meta`/`free`/`uuid`) and trailing data."""
    try:
        size = path.stat().st_size
    except OSError:
        return []
    if size < 16 or size > 32 * 1024 * 1024:
        return []
    raw = path.read_bytes()
    findings: list[Finding] = []
    seen_flags: set[str] = set()
    atoms: list[str] = []
    pos = 0
    while pos + 8 <= len(raw) and len(atoms) < 100:
        box_sz = struct.unpack(">I", raw[pos : pos + 4])[0]
        box_type = raw[pos + 4 : pos + 8].decode("latin-1", errors="replace")
        if not re.fullmatch(r"[ -~]{4}", box_type):
            break
        if box_sz == 1 and pos + 16 <= len(raw):
            box_sz = struct.unpack(">Q", raw[pos + 8 : pos + 16])[0]
        elif box_sz == 0:
            box_sz = len(raw) - pos
        if box_sz < 8 or pos + box_sz > len(raw):
            break
        atoms.append(box_type)
        if box_type in ("udta", "meta", "free", "skip", "uuid", "cmt ", "moov") and box_sz <= 2_097_152:
            for fl in matcher.find_flags_bytes(raw[pos : pos + box_sz]):
                if fl not in seen_flags:
                    seen_flags.add(fl)
                    findings.append(
                        Finding(
                            plugin="forensics",
                            title=f"Flag found inside MP4 `{box_type}` atom",
                            detail=f"{path.name}: `{fl}`",
                            confidence="high",
                            flag_candidate=fl,
                            artifact_path=str(path),
                        )
                    )
        pos += box_sz

    if 0 < pos < len(raw):
        trailing = raw[pos:]
        for fl in matcher.find_flags_bytes(trailing):
            if fl not in seen_flags:
                seen_flags.add(fl)
                findings.append(
                    Finding(
                        plugin="forensics",
                        title="Flag found in MP4 trailing EOF bytes",
                        detail=f"{path.name}: `{fl}`",
                        confidence="high",
                        flag_candidate=fl,
                        artifact_path=str(path),
                    )
                )
    if atoms:
        findings.append(
            Finding(
                plugin="forensics",
                title="MP4/ISO-BMFF box structure parsed",
                detail=f"{path.name}: atoms={atoms[:16]}",
                confidence="info",
                artifact_path=str(path),
            )
        )
    return findings


def inspect_disk_or_sqlite(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Inspect SQLite databases and disk/filesystem images (MBR, GPT, ext2/3/4, NTFS, FAT32, ISO9660)."""
    findings: list[Finding] = []
    data = path.read_bytes()[:2_097_152]

    if data.startswith(b"SQLite format 3\x00"):
        try:
            with sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True) as conn:
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                findings.append(
                    Finding(
                        plugin="forensics",
                        title="SQLite 3 database inspected",
                        detail=f"{path.name}: tables={tables[:15]}",
                        confidence="info",
                        artifact_path=str(path),
                        data={"tables": tables},
                    )
                )
                for tbl in tables[:15]:
                    if not re.fullmatch(r"[A-Za-z0-9_]+", tbl):
                        continue
                    for row in conn.execute(f'SELECT * FROM "{tbl}" LIMIT 200').fetchall():
                        row_txt = " ".join(str(x) for x in row if x is not None)
                        for fl in matcher.find_flags(row_txt):
                            findings.append(
                                Finding(
                                    plugin="forensics",
                                    title=f"Flag found in SQLite table ({tbl})",
                                    detail=f"`{fl}`",
                                    confidence="high",
                                    flag_candidate=fl,
                                    artifact_path=str(path),
                                )
                            )
        except sqlite3.Error:
            pass
        return findings

    fs_tags: list[str] = []
    if len(data) >= 512 and data[510:512] == b"\x55\xaa":
        fs_tags.append("MBR boot signature (0x55AA)")
    if len(data) >= 520 and data[512:520] == b"EFI PART":
        fs_tags.append("GPT partition table")
    if len(data) >= 1082 and data[0x438:0x43A] == b"\x53\xef":
        fs_tags.append("ext2/ext3/ext4 superblock")
    if len(data) >= 90 and data[82:90] == b"FAT32   ":
        fs_tags.append("FAT32 filesystem")
    if len(data) >= 11 and data[3:11] == b"NTFS    ":
        fs_tags.append("NTFS filesystem")
    if len(data) >= 0x8006 and data[0x8001:0x8006] == b"CD001":
        fs_tags.append("ISO9660 filesystem")

    if fs_tags:
        findings.append(
            Finding(
                plugin="forensics",
                title="Disk / filesystem signatures detected",
                detail=f"{path.name}: {', '.join(fs_tags)}",
                confidence="info",
                artifact_path=str(path),
                data={"filesystems": fs_tags},
            )
        )
    findings.extend(extract_fat_filesystem(path, matcher))
    findings.extend(inspect_disk_stream_and_ext(path, matcher))
    return findings


def inspect_memory_dump(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Triage memory dumps (.vmem/.dmp/.raw) for OS banners and environment secrets."""
    head = path.read_bytes()[:4_194_304]
    findings: list[Finding] = []
    os_hints: list[str] = []
    if head.startswith((b"PAGEDUMP", b"PAGEDU64", b"MDMP")):
        os_hints.append("Windows crash/minidump")
    m_lin = re.search(rb"Linux version [^\x00\r\n]{8,100}", head)
    if m_lin:
        os_hints.append(m_lin.group(0).decode("ascii", errors="ignore"))
    if os_hints:
        findings.append(
            Finding(
                plugin="forensics",
                title="Memory dump / kernel signature detected",
                detail=f"{path.name}: {'; '.join(os_hints)} (analyze with Volatility3 `windows.pslist`/`linux.bash`)",
                confidence="info",
                artifact_path=str(path),
            )
        )
    for fl in matcher.find_flags_bytes(head):
        findings.append(
            Finding(
                plugin="forensics",
                title="Flag found in memory dump strings",
                detail=f"{path.name}: `{fl}`",
                confidence="high",
                flag_candidate=fl,
                artifact_path=str(path),
            )
        )
    return findings


class ForensicsPlugin(BasePlugin):
    """Inspects images (PNG/JPEG/GIF/BMP), PDFs, WAV audio, PCAP/PCAPNG, carved archives, disks/SQLite, and memory dumps."""

    name = "forensics"
    category = "forensics"
    description = "PNG/BMP/WAV/GIF/JPEG/PDF/Unicode steg, PCAP/PCAPNG (DNS/ICMP/USB-HID), carving, SQLite/disk & memory triage"
    priority = 30

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(ctx.artifacts or ctx.text)

    def run(self, ctx: ChallengeContext) -> PluginResult:
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []
        carve_dir = Path(ctx.extra["carve_dir"]) if ctx.extra.get("carve_dir") else None

        if ctx.text:
            findings.extend(inspect_text_stego(ctx.text, matcher, "inline text"))

        for artifact in ctx.artifacts:
            sfx = artifact.path.suffix.lower()
            if "PCAPNG" in artifact.magic_type:
                findings.extend(inspect_pcapng(artifact.path, matcher))
            elif "PCAP" in artifact.magic_type:
                findings.extend(inspect_pcap(artifact.path, matcher))
            elif "PNG" in artifact.magic_type:
                png_hits = inspect_png(artifact.path, matcher)
                pil_hits = inspect_image_bitplanes_pil(artifact.path, matcher)
                findings.extend(png_hits)
                findings.extend(pil_hits)
                if not any(f.flag_candidate for f in png_hits + pil_hits) and artifact.size <= 4_194_304:
                    from ctf_tool.plugins.stego import scan_image_stego_deep

                    deep = scan_image_stego_deep(artifact.path.read_bytes(), artifact.path.name, matcher)
                    for df in deep.get("findings", []):
                        df.artifact_path = str(artifact.path)
                        findings.append(df)
            elif artifact.path.read_bytes()[:2] == b"BM" and sfx == ".bmp":
                bmp_hits = inspect_bmp_lsb(artifact.path, matcher)
                pil_hits = inspect_image_bitplanes_pil(artifact.path, matcher)
                findings.extend(bmp_hits)
                findings.extend(pil_hits)
                if not any(f.flag_candidate for f in bmp_hits + pil_hits) and artifact.size <= 4_194_304:
                    from ctf_tool.plugins.stego import scan_image_stego_deep

                    deep = scan_image_stego_deep(artifact.path.read_bytes(), artifact.path.name, matcher)
                    for df in deep.get("findings", []):
                        df.artifact_path = str(artifact.path)
                        findings.append(df)
            elif "WAV" in artifact.magic_type:
                findings.extend(inspect_wav(artifact.path, matcher))
            elif "GIF" in artifact.magic_type:
                findings.extend(inspect_gif(artifact.path, matcher))
                findings.extend(inspect_image_bitplanes_pil(artifact.path, matcher))
            elif "WebP" in artifact.magic_type or sfx == ".webp":
                findings.extend(inspect_image_bitplanes_pil(artifact.path, matcher))
            elif sfx in {".mp4", ".m4v", ".mov"}:
                findings.extend(inspect_mp4_atoms(artifact.path, matcher))
            elif "JPEG" in artifact.magic_type or "PDF" in artifact.magic_type:
                findings.extend(inspect_eof_trailing(artifact.path, artifact, matcher))
                if "PDF" in artifact.magic_type:
                    findings.extend(inspect_pdf_streams(artifact.path, matcher))

            if artifact.embedded_signatures:
                findings.extend(inspect_carved_embedded(artifact.path, artifact, matcher, carve_dir=carve_dir))

            if "archive_error" in artifact.metadata:
                findings.extend(inspect_corrupted_zip(artifact.path, artifact, matcher))

            archive_entries = (
                list(artifact.metadata.get("zip_entries", []))
                + list(artifact.metadata.get("tar_entries", []))
            )
            if any("/.git/" in str(e.get("name", "")) or str(e.get("name", "")).startswith(".git/") or "/hooks/" in str(e.get("name", "")) for e in archive_entries):
                findings.append(
                    Finding(
                        plugin="forensics",
                        title="Git repository detected inside archive",
                        detail=f"{artifact.path.name}: inspect reflog, commit history, dangling blobs (`git fsck --full`), and stash objects",
                        confidence="medium",
                        artifact_path=str(artifact.path),
                    )
                )

            if "SQLite" in artifact.magic_type or "Disk/filesystem" in artifact.magic_type or sfx in {".db", ".sqlite", ".img", ".dd", ".iso"}:
                findings.extend(inspect_disk_or_sqlite(artifact.path, matcher))
            elif sfx in {".dmp", ".vmem", ".mem"} or ("Binary" in artifact.magic_type and artifact.size >= 1_048_576):
                findings.extend(inspect_memory_dump(artifact.path, matcher))
                findings.extend(run_volatility3_optional(artifact.path))
            elif ("text" in artifact.magic_type.lower() or sfx in {".txt", ".md", ".html"}) and artifact.size <= 512 * 1024:
                txt = artifact.path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(inspect_text_stego(txt, matcher, artifact.path.name))

        for gpath in ctx.extra.get("git_dirs", []):
            gdir = Path(gpath)
            if gdir.is_dir():
                findings.extend(inspect_git_objects_raw(gdir, matcher))

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
        )
