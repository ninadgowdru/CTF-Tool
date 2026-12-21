"""Tests for M4 advanced forensics recovery (FAT16/32 deleted files, .git zlib objects, PDF streams, WAV DTMF)."""

from __future__ import annotations

import hashlib
import math
import struct
import zlib
from pathlib import Path

from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.runner import execute_pipeline


def _build_synthetic_fat16_image(flag_text: str) -> bytes:
    """Create a minimal 128 KB FAT16 disk image containing an active file and a deleted 0xE5 flag file."""
    bps = 512
    spc = 1
    reserved = 1
    nfats = 2
    root_ents = 32
    fat_secs = 1
    total_secs = 256
    buf = bytearray(total_secs * bps)

    # BPB header
    buf[0:3] = b"\xeb\x3c\x90"
    buf[3:11] = b"MSWIN4.1"
    struct.pack_into("<HBHBHHBH", buf, 11, bps, spc, reserved, nfats, root_ents, total_secs, 0xF8, fat_secs)
    buf[54:62] = b"FAT16   "
    buf[510:512] = b"\x55\xaa"

    fat_start = reserved * bps
    root_start = (reserved + nfats * fat_secs) * bps
    root_secs = (root_ents * 32) // bps
    data_start = root_start + root_secs * bps

    # Cluster 2: active README.TXT, Cluster 3: deleted FLAG.TXT (0xE5)
    struct.pack_into("<HHHH", buf, fat_start, 0xFFF8, 0xFFFF, 0xFFFF, 0x0000)

    readme_bytes = b"Nothing to see here"
    flag_bytes = flag_text.encode("ascii")
    buf[data_start : data_start + len(readme_bytes)] = readme_bytes
    c3_off = data_start + bps
    buf[c3_off : c3_off + len(flag_bytes)] = flag_bytes

    # Entry 0: README.TXT (cluster 2)
    struct.pack_into("<11sB14sHI", buf, root_start, b"README  TXT", 0x20, b"\x00" * 14, 2, len(readme_bytes))
    # Entry 1: deleted ?LAG.TXT (0xE5, cluster 3)
    struct.pack_into("<11sB14sHI", buf, root_start + 32, b"\xe5LAG    TXT", 0x20, b"\x00" * 14, 3, len(flag_bytes))
    return bytes(buf)


def test_fat16_deleted_file_recovery(tmp_path: Path) -> None:
    img = tmp_path / "disk.img"
    img.write_bytes(_build_synthetic_fat16_image("CTF{fat16_deleted_entry_recovered}"))

    reg = PluginRegistry()
    reg.load_builtin_plugins()
    rep = execute_pipeline(ChallengeContext(files=[img], flag_prefix="CTF"), reg)
    assert "CTF{fat16_deleted_entry_recovered}" in rep.flags_found


def test_git_loose_object_zlib_unpacking_and_pdf_flate_stream(tmp_path: Path) -> None:
    # Loose git blob without git CLI needed
    repo = tmp_path / "repo"
    payload = b"secret=CTF{git_loose_blob_zlib}\n"
    obj = b"blob " + str(len(payload)).encode() + b"\x00" + payload
    oid = hashlib.sha1(obj).hexdigest()
    obj_path = repo / ".git" / "objects" / oid[:2] / oid[2:]
    obj_path.parent.mkdir(parents=True)
    obj_path.write_bytes(zlib.compress(obj))

    # Minimal PDF with FlateDecode compressed stream containing flag
    pdf_path = tmp_path / "doc.pdf"
    zstream = zlib.compress(b"BT (CTF{pdf_flate_stream_ok}) Tj ET")
    pdf_path.write_bytes(b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + zstream + b"\nendstream\n%%EOF")

    reg = PluginRegistry()
    reg.load_builtin_plugins()
    rep = execute_pipeline(
        ChallengeContext(files=[pdf_path], flag_prefix="CTF", extra={"git_dirs": [str(repo)]}),
        reg,
    )
    assert {"CTF{git_loose_blob_zlib}", "CTF{pdf_flate_stream_ok}"} <= set(rep.flags_found)


def test_wav_dtmf_tone_decoding(tmp_path: Path) -> None:
    sr = 8000
    tones = [(697, 1209), (770, 1336), (852, 1477), (941, 1336)]  # '1', '5', '9', '0'
    pcm = bytearray()
    for f1, f2 in tones:
        for i in range(int(sr * 0.08)):
            val = int(6000 * (math.sin(2 * math.pi * f1 * i / sr) + math.sin(2 * math.pi * f2 * i / sr)))
            pcm.extend(struct.pack("<h", val))
        pcm.extend(b"\x00" * (int(sr * 0.04) * 2))

    wav_hdr = struct.pack(
        "<4sI4s4sIHHIIHH4sI",
        b"RIFF",
        36 + len(pcm),
        b"WAVE",
        b"fmt ",
        16,
        1,
        1,
        sr,
        sr * 2,
        2,
        16,
        b"data",
        len(pcm),
    )
    wav_path = tmp_path / "tones.wav"
    wav_path.write_bytes(wav_hdr + bytes(pcm))

    reg = PluginRegistry()
    reg.load_builtin_plugins()
    rep = execute_pipeline(ChallengeContext(files=[wav_path]), reg)
    forensics_res = [r for r in rep.results if r.plugin_name == "forensics"][0]
    assert any(f.data.get("dtmf") == "1590" for f in forensics_res.findings)
