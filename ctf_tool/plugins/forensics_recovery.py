"""Advanced pure-Python forensics recovery: FAT16/32 filesystem extractor, .git object zlib unpacker, PDF streams, WAV DTMF/spectrum & optional Volatility 3."""

from __future__ import annotations

import base64
import importlib.util
import math
import re
import shutil
import struct
import subprocess
import zlib
from pathlib import Path
from typing import Any

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import Finding


# ---------------------------------------------------------------------------
# 1. Pure-Python FAT16 / FAT32 + MBR Partition File & Deleted-Entry Extractor
# ---------------------------------------------------------------------------

def _locate_fat_vbr_offset(disk: bytes) -> int | None:
    if len(disk) < 512:
        return None
    if disk[54:62] in (b"FAT12   ", b"FAT16   ") or disk[82:90] == b"FAT32   " or disk[3:11] in (b"MSWIN4.1", b"mkdosfs ", b"MSDOS5.0"):
        return 0
    # Check MBR partition entries at offset 0x1BE
    if disk[510:512] == b"\x55\xaa":
        for i in range(4):
            off = 446 + i * 16
            ptype = disk[off + 4]
            lba = struct.unpack("<I", disk[off + 8 : off + 12])[0]
            if ptype in (0x01, 0x04, 0x06, 0x0B, 0x0C, 0x0E) and lba > 0:
                byte_off = lba * 512
                if byte_off + 512 <= len(disk):
                    return byte_off
    return None


def _parse_83_name(raw11: bytes, is_deleted: bool) -> str:
    base_bytes = raw11[:8]
    if is_deleted:
        name = "?" + base_bytes[1:].decode("latin-1", errors="replace").rstrip()
    else:
        name = base_bytes.decode("latin-1", errors="replace").rstrip()
    ext = raw11[8:11].decode("latin-1", errors="replace").rstrip()
    return f"{name}.{ext}" if ext else name


def extract_fat_filesystem(
    path: Path,
    matcher: FlagMatcher,
    max_files: int = 80,
) -> list[Finding]:
    """Read MBR/VBR, BPB, FAT table, directories, and deleted entries (0xE5) from FAT16/32 images."""
    size = path.stat().st_size
    if size < 512 or size > 256 * 1024 * 1024:
        return []
    with path.open("rb") as fh:
        probe = fh.read(min(size, 2 * 1024 * 1024))
        vbr_off = _locate_fat_vbr_offset(probe)
        if vbr_off is None:
            return []
        fh.seek(0)
        disk = fh.read()

    vbr = disk[vbr_off : vbr_off + 512]
    if len(vbr) < 90:
        return []
    bps, spc, reserved, nfats, root_ents, tot16, _media, fsz16 = struct.unpack("<HBHBHHBH", vbr[11:24])
    tot32 = struct.unpack("<I", vbr[32:36])[0]
    if bps not in (512, 1024, 2048, 4096) or spc == 0 or nfats == 0:
        return []

    is_fat32 = fsz16 == 0 and root_ents == 0
    if is_fat32:
        fat_sz = struct.unpack("<I", vbr[36:40])[0]
        root_cluster = struct.unpack("<I", vbr[44:48])[0]
    else:
        fat_sz = fsz16
        root_cluster = 0

    fat_start = vbr_off + reserved * bps
    root_dir_sectors = ((root_ents * 32) + (bps - 1)) // bps
    root_dir_start = fat_start + nfats * fat_sz * bps
    data_start = root_dir_start + root_dir_sectors * bps
    cluster_bytes = bps * spc
    total_sectors = tot16 if tot16 else tot32
    if total_sectors == 0 or data_start >= len(disk):
        return []

    def _next_cluster(c: int) -> int | None:
        if is_fat32:
            off = fat_start + c * 4
            if off + 4 > len(disk):
                return None
            val = struct.unpack("<I", disk[off : off + 4])[0] & 0x0FFFFFFF
            return val if 2 <= val < 0x0FFFFFF8 else None
        off = fat_start + c * 2
        if off + 2 > len(disk):
            return None
        val = struct.unpack("<H", disk[off : off + 2])[0]
        return val if 2 <= val < 0xFFF8 else None

    def _read_cluster_chain(start_cluster: int, max_bytes: int = 524_288) -> bytes:
        if start_cluster < 2:
            return b""
        out = bytearray()
        cur: int | None = start_cluster
        seen_c: set[int] = set()
        while cur is not None and cur not in seen_c and len(out) < max_bytes:
            seen_c.add(cur)
            c_off = data_start + (cur - 2) * cluster_bytes
            if c_off + cluster_bytes > len(disk):
                break
            out.extend(disk[c_off : c_off + cluster_bytes])
            cur = _next_cluster(cur)
        return bytes(out[:max_bytes])

    findings: list[Finding] = []
    listed: list[str] = []
    recovered_flags: set[str] = set()
    dir_queue: list[tuple[str, bytes, bool]] = []

    if is_fat32:
        dir_queue.append(("", _read_cluster_chain(root_cluster, 262_144), False))
    else:
        dir_queue.append(("", disk[root_dir_start : root_dir_start + root_dir_sectors * bps], False))

    visited_clusters: set[int] = set()
    while dir_queue and len(listed) < max_files:
        prefix_path, dir_bytes, parent_deleted = dir_queue.pop(0)
        for pos in range(0, len(dir_bytes) - 31, 32):
            ent = dir_bytes[pos : pos + 32]
            first_b = ent[0]
            if first_b == 0x00:
                break
            attr = ent[11]
            if attr == 0x0F or (attr & 0x08):  # LFN or Volume ID
                continue
            is_del = parent_deleted or (first_b == 0xE5)
            name = _parse_83_name(ent[:11], first_b == 0xE5)
            if name in (".", ".."):
                continue
            hi_c = struct.unpack("<H", ent[20:22])[0]
            lo_c = struct.unpack("<H", ent[26:28])[0]
            fsize = struct.unpack("<I", ent[28:32])[0]
            first_cluster = ((hi_c << 16) | lo_c) if is_fat32 else lo_c
            full_name = f"{prefix_path}/{name}".lstrip("/")
            tag = "[DEL] " if is_del else ""
            listed.append(f"{tag}{full_name} ({fsize}B)")

            if (attr & 0x10) and first_cluster >= 2 and first_cluster not in visited_clusters:
                visited_clusters.add(first_cluster)
                sub_bytes = _read_cluster_chain(first_cluster, 131_072)
                if sub_bytes:
                    dir_queue.append((full_name, sub_bytes, is_del))
            elif not (attr & 0x10) and first_cluster >= 2 and 0 < fsize <= 2_097_152:
                # For deleted entries where FAT chain was zeroed, try contiguous cluster read fallback
                payload = _read_cluster_chain(first_cluster, min(fsize + cluster_bytes, 524_288))
                if len(payload) < fsize and is_del:
                    c_off = data_start + (first_cluster - 2) * cluster_bytes
                    payload = disk[c_off : min(len(disk), c_off + fsize)]
                payload = payload[:fsize]
                ascii_blob = b"\n".join(m.group(0) for m in re.finditer(rb"[\x20-\x7e]{6,}", payload))
                for fl in matcher.find_flags_bytes(ascii_blob):
                    if fl not in recovered_flags:
                        recovered_flags.add(fl)
                        findings.append(
                            Finding(
                                plugin="forensics",
                                title=f"Flag recovered from FAT{' (deleted)' if is_del else ''} file ({full_name})",
                                detail=f"{path.name}: `{fl}`",
                                confidence="high",
                                flag_candidate=fl,
                                artifact_path=str(path),
                            )
                        )

    if listed:
        findings.insert(
            0,
            Finding(
                plugin="forensics",
                title=f"FAT{'32' if is_fat32 else '16'} filesystem entries extracted",
                detail=f"{path.name}: {len(listed)} entries -> {listed[:15]}",
                confidence="medium",
                artifact_path=str(path),
                data={"fat_entries": listed},
            ),
        )
    return findings


# ---------------------------------------------------------------------------
# 2. Pure-Python Loose .git Object Decompressor (Handles Dangling/Corrupt Objects)
# ---------------------------------------------------------------------------

def inspect_git_objects_raw(repo_dir: Path, matcher: FlagMatcher) -> list[Finding]:
    """Decompress loose .git/objects/* (and bare git repos) and inspect reflogs without relying solely on git CLI."""
    if repo_dir.name == ".git" or (repo_dir / "objects").is_dir():
        git_dir = repo_dir
    else:
        git_dir = repo_dir / ".git"
    obj_dir = git_dir / "objects"
    if not obj_dir.is_dir():
        return []
    findings: list[Finding] = []
    obj_count = 0
    seen_flags: set[str] = set()

    for sub in sorted(obj_dir.iterdir()):
        if not sub.is_dir() or len(sub.name) != 2 or not re.fullmatch(r"[0-9a-fA-F]{2}", sub.name):
            continue
        for obj_file in sorted(sub.iterdir()):
            if not obj_file.is_file() or obj_file.stat().st_size > 2_097_152:
                continue
            try:
                raw = zlib.decompress(obj_file.read_bytes())
            except zlib.error:
                continue
            obj_count += 1
            nul = raw.find(b"\x00")
            header = raw[:nul].decode("ascii", errors="ignore") if nul != -1 else "unknown"
            body = raw[nul + 1 :] if nul != -1 else raw
            for fl in matcher.find_flags_bytes(body):
                if fl not in seen_flags:
                    seen_flags.add(fl)
                    findings.append(
                        Finding(
                            plugin="forensics",
                            title=f"Flag recovered in loose git {header.split()[0]} ({sub.name}{obj_file.name[:6]})",
                            detail=f"`{fl}`",
                            confidence="high",
                            flag_candidate=fl,
                            artifact_path=str(obj_file),
                        )
                    )
            if obj_count >= 500:
                break

    if obj_count:
        findings.append(
            Finding(
                plugin="forensics",
                title="Loose Git objects decompressed",
                detail=f"{repo_dir.name}: inspected {obj_count} zlib git object(s)",
                confidence="info",
                data={"git_objects_count": obj_count},
            )
        )

    # Scan .git/logs, COMMIT_EDITMSG, refs and .pack files for embedded zlib objects/flags
    for extra_sub in ("logs", "refs"):
        sub_p = git_dir / extra_sub
        if sub_p.is_dir():
            for fp in sorted(sub_p.rglob("*")):
                if fp.is_file() and fp.stat().st_size <= 1_048_576:
                    for fl in matcher.find_flags_bytes(fp.read_bytes()):
                        if fl not in seen_flags:
                            seen_flags.add(fl)
                            findings.append(
                                Finding(
                                    plugin="forensics",
                                    title=f"Flag recovered in git {extra_sub} ({fp.name})",
                                    detail=f"`{fl}`",
                                    confidence="high",
                                    flag_candidate=fl,
                                    artifact_path=str(fp),
                                )
                            )

    pack_dir = obj_dir / "pack"
    if pack_dir.is_dir():
        for pack_file in sorted(pack_dir.glob("*.pack")):
            if pack_file.stat().st_size > 16 * 1024 * 1024:
                continue
            pack_bytes = pack_file.read_bytes()
            if not pack_bytes.startswith(b"PACK"):
                continue
            pos = 12
            pack_hits = 0
            while pos < len(pack_bytes) - 2 and pack_hits < 400:
                if (pack_bytes[pos] & 0x70) == 0:
                    pos += 1
                    continue
                # Scan past variable-length pack object header + optional ref/ofs delta base
                hdr_type = (pack_bytes[pos] >> 4) & 0x7
                cur = pos
                while cur < len(pack_bytes) and (pack_bytes[cur] & 0x80):
                    cur += 1
                cur += 1
                if hdr_type == 7:
                    cur += 20
                elif hdr_type == 6:
                    while cur < len(pack_bytes) and (pack_bytes[cur] & 0x80):
                        cur += 1
                    cur += 1
                if cur < len(pack_bytes) and pack_bytes[cur] == 0x78:
                    try:
                        dec = zlib.decompressobj()
                        plain = dec.decompress(pack_bytes[cur : cur + 262_144], 524_288)
                        pack_hits += 1
                        for fl in matcher.find_flags_bytes(plain):
                            if fl not in seen_flags:
                                seen_flags.add(fl)
                                findings.append(
                                    Finding(
                                        plugin="forensics",
                                        title=f"Flag recovered in git packfile ({pack_file.name})",
                                        detail=f"`{fl}`",
                                        confidence="high",
                                        flag_candidate=fl,
                                        artifact_path=str(pack_file),
                                    )
                                )
                        pos = cur + (len(pack_bytes[cur : cur + 262_144]) - len(dec.unused_data))
                        continue
                    except zlib.error:
                        pass
                pos += 1
    return findings


# ---------------------------------------------------------------------------
# 3. PDF FlateDecode / ASCII85 / ASCIIHex & Inner-Object Stream Decompressor
# ---------------------------------------------------------------------------

def _scan_pdf_decoded_payload(
    plain: bytes,
    path: Path,
    matcher: FlagMatcher,
    seen_flags: set[str],
    findings: list[Finding],
    label: str,
) -> None:
    for fl in matcher.find_flags_bytes(plain):
        if fl not in seen_flags:
            seen_flags.add(fl)
            findings.append(
                Finding(
                    plugin="forensics",
                    title=f"Flag recovered in PDF {label}",
                    detail=f"{path.name}: `{fl}`",
                    confidence="high",
                    flag_candidate=fl,
                    artifact_path=str(path),
                )
            )
    # Also scan nested gzip or base64 blobs inside PDF streams
    if plain.startswith(b"\x1f\x8b"):
        try:
            inner = zlib.decompress(plain, 16 + zlib.MAX_WBITS)
            for fl in matcher.find_flags_bytes(inner):
                if fl not in seen_flags:
                    seen_flags.add(fl)
                    findings.append(
                        Finding(
                            plugin="forensics",
                            title=f"Flag recovered in gzipped PDF {label}",
                            detail=f"{path.name}: `{fl}`",
                            confidence="high",
                            flag_candidate=fl,
                            artifact_path=str(path),
                        )
                    )
        except zlib.error:
            pass
    for b64_m in re.finditer(rb"[A-Za-z0-9+/]{24,}={0,2}", plain[:262_144]):
        try:
            raw_b64 = base64.b64decode(b64_m.group(0))
            for fl in matcher.find_flags_bytes(raw_b64):
                if fl not in seen_flags:
                    seen_flags.add(fl)
                    findings.append(
                        Finding(
                            plugin="forensics",
                            title=f"Flag recovered in Base64 inside PDF {label}",
                            detail=f"{path.name}: `{fl}`",
                            confidence="high",
                            flag_candidate=fl,
                            artifact_path=str(path),
                        )
                    )
        except Exception:
            pass


def inspect_pdf_streams(path: Path, matcher: FlagMatcher, max_streams: int = 200) -> list[Finding]:
    """Decompress PDF FlateDecode, ASCII85, and ASCIIHex streams and scan recovered contents."""
    raw = path.read_bytes()
    if not raw.startswith(b"%PDF-"):
        return []
    findings: list[Finding] = []
    stream_re = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
    decompressed_count = 0
    seen_flags: set[str] = set()

    for m in stream_re.finditer(raw):
        if decompressed_count >= max_streams:
            break
        blob = m.group(1)
        if len(blob) > 12_582_912:
            continue
        dict_ctx = raw[max(0, m.start() - 300) : m.start()]
        plain: bytes | None = None
        label = "FlateDecode stream"

        if b"ASCIIHexDecode" in dict_ctx:
            hex_clean = re.sub(rb"[^0-9a-fA-F]", b"", blob.split(b">", 1)[0])
            if len(hex_clean) >= 4 and len(hex_clean) % 2 == 0:
                plain = bytes.fromhex(hex_clean.decode("ascii"))
                label = "ASCIIHexDecode stream"
        elif b"ASCII85Decode" in dict_ctx:
            try:
                plain = base64.a85decode(blob.strip(), adobe=True)
                label = "ASCII85Decode stream"
            except Exception:
                plain = None

        if plain is None:
            for wbits in (15, -15):
                try:
                    plain = zlib.decompress(blob, wbits)
                    break
                except zlib.error:
                    continue
        else:
            # Handle layered ASCII85/Hex -> FlateDecode
            for wbits in (15, -15):
                try:
                    plain = zlib.decompress(plain, wbits)
                    label = f"{label}+Flate"
                    break
                except zlib.error:
                    continue

        if plain is not None:
            decompressed_count += 1
            _scan_pdf_decoded_payload(plain, path, matcher, seen_flags, findings, label)

    if decompressed_count:
        findings.append(
            Finding(
                plugin="forensics",
                title="PDF FlateDecode/encoded streams unpacked",
                detail=f"{path.name}: unpacked {decompressed_count} stream(s)",
                confidence="info",
                artifact_path=str(path),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# 3b. Streaming Large Disk Image & ext2/3/4 Directory/Flag Scanner
# ---------------------------------------------------------------------------

def inspect_disk_stream_and_ext(
    path: Path,
    matcher: FlagMatcher,
    max_scan_bytes: int = 256 * 1024 * 1024,
) -> list[Finding]:
    """Stream large disk images (MBR/GPT/ext2-4/raw blocks) up to 256MB without OOM."""
    try:
        fsize = path.stat().st_size
    except OSError:
        return []
    if fsize <= 0:
        return []

    findings: list[Finding] = []
    seen_flags: set[str] = set()
    chunk_size = 2 * 1024 * 1024
    overlap = 4096
    gz_carved = 0

    with path.open("rb") as fh:
        head = fh.read(min(fsize, 2 * 1024 * 1024))
        ext_filenames: list[str] = []
        # Check ext2/3/4 superblock at offset 0x400 or MBR partitions
        candidate_offsets = [0]
        if len(head) >= 512 and head[510:512] == b"\x55\xaa":
            for pe in range(4):
                entry = head[446 + pe * 16 : 462 + pe * 16]
                lba_start = struct.unpack("<I", entry[8:12])[0]
                if 0 < lba_start < 1_000_000:
                    candidate_offsets.append(lba_start * 512)
        for base in candidate_offsets:
            if base + 0x464 <= len(head) and head[base + 0x438 : base + 0x43A] == b"\x53\xef":
                # Scan first 2MB for printable ext2 directory entry filenames (`\x01|\x02` file_type)
                for off in range(base + 0x800, min(len(head) - 12, base + 512 * 1024), 4):
                    inode_n, rec_len, name_len, ftype = struct.unpack("<IHBB", head[off : off + 8])
                    if inode_n > 0 and 8 <= rec_len <= 264 and rec_len % 4 == 0 and 1 <= name_len <= rec_len - 8 and ftype in (1, 2):
                        raw_nm = head[off + 8 : off + 8 + name_len]
                        if all(32 <= b <= 126 for b in raw_nm) and b"/" not in raw_nm:
                            nm = raw_nm.decode("ascii")
                            if nm not in (".", "..") and nm not in ext_filenames and len(ext_filenames) < 40:
                                ext_filenames.append(nm)
        if ext_filenames:
            findings.append(
                Finding(
                    plugin="forensics",
                    title="ext2/3/4 directory filenames recovered",
                    detail=f"{path.name}: {', '.join(ext_filenames[:20])}",
                    confidence="info",
                    artifact_path=str(path),
                    data={"ext_filenames": ext_filenames},
                )
            )

        # Streaming chunked scan across disk image up to max_scan_bytes
        fh.seek(0)
        offset = 0
        tail = b""
        limit = min(fsize, max_scan_bytes)
        while offset < limit:
            buf = fh.read(chunk_size)
            if not buf:
                break
            window = tail + buf
            for fl in matcher.find_flags_bytes(window):
                if fl not in seen_flags:
                    seen_flags.add(fl)
                    findings.append(
                        Finding(
                            plugin="forensics",
                            title="Flag recovered in streaming disk image scan",
                            detail=f"{path.name} @ ~0x{max(0, offset - len(tail)):x}: `{fl}`",
                            confidence="high",
                            flag_candidate=fl,
                            artifact_path=str(path),
                        )
                    )
            # Check carved gzip blocks (up to 8 blocks) inside unallocated disk slack
            if gz_carved < 8:
                gpos = 0
                while gz_carved < 8:
                    gpos = window.find(b"\x1f\x8b\x08", gpos)
                    if gpos < 0:
                        break
                    try:
                        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        plain = dec.decompress(window[gpos : gpos + 262_144], 524_288)
                        if plain:
                            gz_carved += 1
                            for fl in matcher.find_flags_bytes(plain):
                                if fl not in seen_flags:
                                    seen_flags.add(fl)
                                    findings.append(
                                        Finding(
                                            plugin="forensics",
                                            title="Flag recovered in carved gzip stream on disk",
                                            detail=f"{path.name}: `{fl}`",
                                            confidence="high",
                                            flag_candidate=fl,
                                            artifact_path=str(path),
                                        )
                                    )
                    except zlib.error:
                        pass
                    gpos += 4
            tail = buf[-overlap:] if len(buf) >= overlap else buf
            offset += len(buf)
    return findings


# ---------------------------------------------------------------------------
# 4. WAV Audio Goertzel DTMF & Spectrogram Frequency Peak Analysis
# ---------------------------------------------------------------------------

_DTMF_ROWS = (697, 770, 852, 941)
_DTMF_COLS = (1209, 1336, 1477, 1633)
_DTMF_KEYS = (
    ("1", "2", "3", "A"),
    ("4", "5", "6", "B"),
    ("7", "8", "9", "C"),
    ("*", "0", "#", "D"),
)


def _goertzel_power(frame: list[int], freq: float, sample_rate: int) -> float:
    n = len(frame)
    omega = 2.0 * math.pi * freq / sample_rate
    coeff = 2.0 * math.cos(omega)
    q1 = 0.0
    q2 = 0.0
    for s in frame:
        q0 = coeff * q1 - q2 + s
        q2 = q1
        q1 = q0
    return (q1 * q1 + q2 * q2 - q1 * q2 * coeff) / max(1, n * n)


def analyze_wav_dtmf_spectrum(
    pcm_data: bytes,
    sample_rate: int,
    channels: int,
    bits_per_sample: int,
    path_name: str,
) -> list[Finding]:
    """Decode DTMF dial-tone digits from mono/stereo 16-bit PCM WAV via Goertzel DFT filters."""
    if bits_per_sample != 16 or sample_rate < 4000 or channels not in (1, 2):
        return []
    step = 2 * channels
    total_frames = min(len(pcm_data) // step, sample_rate * 20)
    if total_frames < sample_rate // 10:
        return []
    mono = [struct.unpack_from("<h", pcm_data, i * step)[0] for i in range(total_frames)]

    win = max(160, int(sample_rate * 0.04))  # 40ms frames
    hop = win
    digits: list[str] = []
    prev_sym: str | None = None

    for start in range(0, len(mono) - win + 1, hop):
        frame = mono[start : start + win]
        energy = sum(s * s for s in frame) / win
        if energy < 2_000.0:
            prev_sym = None
            continue
        row_pows = [_goertzel_power(frame, f, sample_rate) for f in _DTMF_ROWS]
        col_pows = [_goertzel_power(frame, f, sample_rate) for f in _DTMF_COLS]
        r_idx = max(range(4), key=row_pows.__getitem__)
        c_idx = max(range(4), key=col_pows.__getitem__)
        r_max, c_max = row_pows[r_idx], col_pows[c_idx]
        r_sec = sorted(row_pows)[-2]
        c_sec = sorted(col_pows)[-2]
        if r_max > energy * 0.08 and c_max > energy * 0.08 and r_max > r_sec * 3.0 and c_max > c_sec * 3.0:
            sym = _DTMF_KEYS[r_idx][c_idx]
            if sym != prev_sym:
                digits.append(sym)
                prev_sym = sym
        else:
            prev_sym = None

    if len(digits) < 3:
        return []
    seq = "".join(digits)
    return [
        Finding(
            plugin="forensics",
            title="WAV DTMF dial tones decoded",
            detail=f"{path_name}: sequence='{seq}'",
            confidence="medium",
            data={"dtmf": seq},
        )
    ]


# ---------------------------------------------------------------------------
# 5. Optional Volatility 3 Integration
# ---------------------------------------------------------------------------

def run_volatility3_optional(mem_path: Path, timeout_s: float = 15.0) -> list[Finding]:
    """Run read-only Volatility 3 banner check if volatility3 CLI/package is available."""
    vol_bin = shutil.which("vol") or shutil.which("vol3")
    has_mod = importlib.util.find_spec("volatility3") is not None
    if not vol_bin and not has_mod:
        return []
    cmd = [vol_bin, "-f", str(mem_path), "banners.Banners"] if vol_bin else ["python", "-m", "volatility3.cli", "-f", str(mem_path), "banners.Banners"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
        if proc.returncode == 0 and proc.stdout.strip():
            return [
                Finding(
                    plugin="forensics",
                    title="Volatility 3 banners extracted",
                    detail=proc.stdout.strip()[:260],
                    confidence="info",
                    artifact_path=str(mem_path),
                )
            ]
    except (OSError, subprocess.SubprocessError):
        pass
    return []
