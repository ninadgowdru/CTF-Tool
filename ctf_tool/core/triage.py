"""Universal file triage: magic detection, entropy, hashes, strings, and archive peek."""

from __future__ import annotations

import hashlib
import math
import re
import struct
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import FileArtifact, Finding

_ASCII_STRINGS_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16LE_STRINGS_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

_MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"GIF87a", "GIF87a image"),
    (b"GIF89a", "GIF89a image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"PK\x05\x06", "ZIP archive (empty)"),
    (b"\x1f\x8b\x08", "GZIP archive"),
    (b"BZh", "BZIP2 archive"),
    (b"\xfd7zXZ\x00", "XZ archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"\x7fELF", "ELF binary"),
    (b"MZ", "PE/DOS executable"),
    (b"\xd4\xc3\xb2\xa1", "PCAP capture (little-endian)"),
    (b"\xa1\xb2\xc3\xd4", "PCAP capture (big-endian)"),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG capture"),
    (b"SQLite format 3\x00", "SQLite 3 database"),
    (b"\x03\xd9\xa2\x9a", "KeePass database (.kdbx)"),
    (b"dex\n03", "Android DEX bytecode"),
    (b"\xfe\xed\xfa\xce", "Mach-O 32-bit binary"),
    (b"\xce\xfa\xed\xfe", "Mach-O 32-bit binary"),
    (b"\xfe\xed\xfa\xcf", "Mach-O 64-bit binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit binary"),
    (b"\x00asm", "WebAssembly (.wasm)"),
    (b"\x1bLua", "Lua bytecode (.luac)"),
    (b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f", "Hermes bytecode (React Native)"),
    (b"GDPC", "Godot resource pack (.pck)"),
    (b"II*\x00", "TIFF image (little-endian)"),
    (b"MM\x00*", "TIFF image (big-endian)"),
    (b"ID3", "MP3 audio (ID3)"),
    (b"fLaC", "FLAC audio"),
    (b"OggS", "OGG container"),
]

_EMBEDDED_SIGS: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff\xe0", "JPEG"),
    (b"%PDF-", "PDF"),
    (b"PK\x03\x04", "ZIP"),
    (b"\x1f\x8b\x08", "GZIP"),
    (b"\x7fELF", "ELF"),
    (b"SQLite format 3\x00", "SQLite"),
]


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits per byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def detect_magic(data: bytes, path: Path | None = None) -> str:
    """Identify file format via header magic bytes or text heuristic."""
    if not data:
        return "Empty file"
    if data[:4] == b"RIFF" and len(data) >= 12:
        if data[8:12] == b"WAVE":
            return "WAV audio (RIFF)"
        if data[8:12] == b"WEBP":
            return "WebP image (RIFF)"
        if data[8:12] == b"AVI ":
            return "AVI video (RIFF)"
        return "RIFF container"
    if len(data) >= 12 and data[4:8] == b"ftyp":
        return "MP4/QuickTime media container"
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "Matroska/WebM video"
    if len(data) >= 12 and data[8:12] in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d") and data[:4] != b"\x0a\x0d\x0d\x0a":
        return "PCAPNG capture (tampered header)"
    if len(data) >= 26 and data[:2] == b"BM" and int.from_bytes(data[14:18], "little") in (12, 40, 52, 56, 108, 124):
        return "BMP image"
    if len(data) >= 4 and data[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "MP3 audio (MPEG frame)"
    if data[:4] == b"\xca\xfe\xba\xbe" and len(data) >= 8:
        nfat_or_minor = int.from_bytes(data[4:8], "big")
        return "Mach-O universal binary" if 1 <= nfat_or_minor <= 20 else "Java .class bytecode"
    for sig, label in _MAGIC_SIGNATURES:
        if data.startswith(sig):
            return label
    if len(data) >= 512 and (
        data[3:11] in (b"MSWIN4.1", b"NTFS    ", b"EXFAT   ", b"mkdosfs ")
        or b"FAT32   " in data[48:96]
        or b"FAT16   " in data[48:96]
        or (data[510:512] == b"\x55\xaa" and data[0] in (0xEB, 0xE9, 0x88, 0x33))
    ):
        return "Disk/filesystem image (FAT/NTFS/MBR)"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "TAR archive"
    if len(data) >= 16 and data[2:4] == b"\x0d\x0a" and (
        (path and path.suffix.lower() == ".pyc") or (3390 <= int.from_bytes(data[:2], "little") <= 3700)
    ):
        return "Python bytecode (.pyc)"
    sample = data[:4096]
    printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    if printable / len(sample) > 0.9:
        sample_text = sample.decode("ascii", errors="ignore")
        ihex_lines = [ln.strip() for ln in sample_text.splitlines()[:5] if ln.strip()]
        if ihex_lines and all(re.fullmatch(r":[0-9A-Fa-f]{10,}", ln) for ln in ihex_lines):
            return "Intel HEX firmware image"
        suffix = path.suffix.lower() if path else ""
        if suffix == ".eml":
            return "Email message (.eml)"
        if suffix == ".rdef" or "resource(" in sample_text[:200]:
            return "BeOS resource file (.rdef)"
        if suffix in {".py", ".sage", ".js", ".c", ".cpp", ".html", ".json", ".txt", ".md"}:
            return f"Text/source ({suffix})"
        return "ASCII/UTF-8 text"
    return "Binary/unknown data"


def extract_strings(data: bytes, limit: int = 200) -> list[str]:
    """Extract printable ASCII and UTF-16LE strings from binary data."""
    found: list[str] = []
    seen: set[str] = set()
    for match in _ASCII_STRINGS_RE.finditer(data):
        s = match.group(0).decode("ascii", errors="ignore")
        if s not in seen:
            seen.add(s)
            found.append(s)
            if len(found) >= limit:
                return found
    for match in _UTF16LE_STRINGS_RE.finditer(data):
        s = match.group(0).decode("utf-16-le", errors="ignore")
        if s not in seen:
            seen.add(s)
            found.append(s)
            if len(found) >= limit:
                break
    return found


def scan_embedded_signatures(data: bytes, max_hits: int = 25) -> list[tuple[int, str]]:
    """Locate magic signatures appearing at non-zero offsets (e.g., appended archives)."""
    hits: list[tuple[int, str]] = []
    for sig, label in _EMBEDDED_SIGS:
        start = 1
        while len(hits) < max_hits:
            idx = data.find(sig, start)
            if idx == -1:
                break
            hits.append((idx, label))
            start = idx + len(sig)
    hits.sort(key=lambda item: item[0])
    return hits[:max_hits]


def _scan_raw_zip_local_headers(data: bytes, limit: int = 50) -> list[dict[str, object]]:
    """Fallback scan of PK\\x03\\x04 local file headers for damaged/non-standard ZIP files."""
    entries: list[dict[str, object]] = []
    pos = 0
    while len(entries) < limit:
        idx = data.find(b"PK\x03\x04", pos)
        if idx == -1 or idx + 30 > len(data):
            break
        ver, flags, method, _mtime, _mdate, _crc, csize, usize, nlen, elen = struct.unpack(
            "<HHHHHIIIHH", data[idx + 4 : idx + 30]
        )
        name_end = idx + 30 + nlen
        if name_end <= len(data) and nlen <= 512:
            name = data[idx + 30 : name_end].decode("utf-8", errors="replace")
            entries.append(
                {
                    "name": name,
                    "offset": idx,
                    "version": ver,
                    "method": method,
                    "encrypted": bool(flags & 0x1),
                    "compressed": csize,
                    "size": usize,
                    "extra_len": elen,
                }
            )
        pos = idx + 4
    return entries


def inspect_archive_metadata(path: Path, data: bytes | None = None) -> dict[str, object]:
    """Safely list entries inside ZIP or TAR files without extracting them."""
    meta: dict[str, object] = {}
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                entries = []
                for info in zf.infolist()[:50]:
                    entries.append(
                        {
                            "name": info.filename,
                            "size": info.file_size,
                            "compressed": info.compress_size,
                            "encrypted": bool(info.flag_bits & 0x1),
                        }
                    )
                meta["zip_entries"] = entries
                if zf.comment:
                    meta["zip_comment"] = zf.comment.decode("utf-8", errors="replace")
        elif (data is not None and data.startswith(b"PK\x03\x04")) or (
            path.suffix.lower() in {".zip", ".apk", ".jar"}
        ):
            raw = data if data is not None else path.read_bytes()
            if raw.startswith(b"PK\x03\x04") or path.suffix.lower() == ".zip":
                meta["archive_error"] = "BadZipFile: invalid or truncated ZIP central directory"
                if b"PK\x03\x04" in raw:
                    meta["zip_raw_entries"] = _scan_raw_zip_local_headers(raw)
        elif tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                meta["tar_entries"] = [
                    {"name": m.name, "size": m.size, "type": "dir" if m.isdir() else "file"}
                    for m in tf.getmembers()[:50]
                ]
    except (zipfile.BadZipFile, tarfile.TarError, NotImplementedError, OSError, EOFError, ValueError) as exc:
        meta["archive_error"] = f"{type(exc).__name__}: {exc}"
        raw = data if data is not None else path.read_bytes()
        if b"PK\x03\x04" in raw:
            meta["zip_raw_entries"] = _scan_raw_zip_local_headers(raw)
    return meta


def triage_file(path: Path, matcher: FlagMatcher) -> tuple[FileArtifact, list[Finding]]:
    """Run universal triage on a single file and return its artifact and findings."""
    data = path.read_bytes()
    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    magic_type = detect_magic(data, path)
    entropy = shannon_entropy(data)
    strings = extract_strings(data, limit=250)
    embedded = scan_embedded_signatures(data)
    metadata = inspect_archive_metadata(path, data)

    artifact = FileArtifact(
        path=path,
        size=len(data),
        sha256=sha256,
        md5=md5,
        magic_type=magic_type,
        entropy=entropy,
        strings_preview=strings[:25],
        embedded_signatures=embedded,
        metadata=metadata,
    )

    findings: list[Finding] = []
    # Check raw bytes & extracted strings for direct flag matches
    joined_strings = "\n".join(strings)
    for flag in matcher.find_flags(joined_strings):
        findings.append(
            Finding(
                plugin="triage",
                title="Direct flag match in file strings",
                detail=f"Found `{flag}` in {path.name}",
                confidence="high",
                flag_candidate=flag,
                artifact_path=str(path),
            )
        )

    # Check encoded prefix hints (e.g. Base64/Hex of known prefix)
    hints = matcher.encoded_prefix_hints()
    if hints:
        text_latin = data.decode("latin-1", errors="ignore")
        for kind, hint in hints.items():
            if hint in text_latin:
                findings.append(
                    Finding(
                        plugin="triage",
                        title=f"Encoded flag prefix hint ({kind})",
                        detail=f"Found `{hint}` in {path.name}",
                        confidence="medium",
                        artifact_path=str(path),
                    )
                )

    if embedded:
        summary = ", ".join(f"{sig}@0x{off:x}" for off, sig in embedded[:8])
        findings.append(
            Finding(
                plugin="triage",
                title="Embedded file signatures detected",
                detail=f"Found signatures at non-zero offsets in {path.name}: {summary}",
                confidence="medium",
                artifact_path=str(path),
                data={"signatures": embedded},
            )
        )

    if entropy >= 7.6 and len(data) >= 128:
        findings.append(
            Finding(
                plugin="triage",
                title="High entropy payload",
                detail=f"{path.name} has Shannon entropy {entropy:.2f}/8.0 (likely compressed or encrypted)",
                confidence="info",
                artifact_path=str(path),
            )
        )

    if "archive_error" in metadata:
        raw_names = [str(e.get("name", "")) for e in metadata.get("zip_raw_entries", [])]  # type: ignore[union-attr]
        raw_part = f"; raw local headers={raw_names[:8]}" if raw_names else ""
        findings.append(
            Finding(
                plugin="triage",
                title="Malformed or non-standard archive header",
                detail=f"{path.name}: {metadata['archive_error']}{raw_part}",
                confidence="medium",
                artifact_path=str(path),
                data={"archive_error": metadata["archive_error"], "raw_entries": raw_names[:20]},
            )
        )

    if "zip_comment" in metadata:
        comment = str(metadata["zip_comment"])
        zip_flags = matcher.find_flags(comment)
        findings.append(
            Finding(
                plugin="triage",
                title="ZIP archive comment present",
                detail=f"Comment in {path.name}: {comment[:200]}",
                confidence="high" if zip_flags else "low",
                flag_candidate=zip_flags[0] if zip_flags else None,
                artifact_path=str(path),
            )
        )

    for entry in list(metadata.get("zip_entries", [])) + list(metadata.get("tar_entries", [])):  # type: ignore[arg-type]
        ename = str(entry.get("name", ""))
        for eflag in matcher.find_flags(ename):
            findings.append(
                Finding(
                    plugin="triage",
                    title="Flag match in archive member filename",
                    detail=f"{path.name}: {ename}",
                    confidence="high",
                    flag_candidate=eflag,
                    artifact_path=str(path),
                )
            )

    return artifact, findings
