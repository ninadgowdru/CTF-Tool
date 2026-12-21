"""Tests for ForensicsPlugin (PNG chunks, LSB extraction, trailing EOF, PCAP)."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.triage import triage_file
from ctf_tool.plugins.forensics import (
    ForensicsPlugin,
    inspect_gif,
    inspect_pcap,
    inspect_pcapng,
    inspect_png,
    inspect_wav,
)


def _make_png_chunk(ctype: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)


def _build_lsb_png(secret: bytes) -> bytes:
    # 8-bit RGB image wide enough to carry secret bits
    bits = []
    for byte in secret:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    width = 32
    height = max(2, (len(bits) // 3 + width - 1) // width + 1)
    scanlines = bytearray()
    bit_idx = 0
    for _ in range(height):
        scanlines.append(0)  # filter type 0
        for _ in range(width * 3):
            b = bits[bit_idx] if bit_idx < len(bits) else 0
            scanlines.append(0x40 | b)
            bit_idx += 1

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(scanlines))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _make_png_chunk(b"IHDR", ihdr)
        + _make_png_chunk(b"tEXt", b"Author\x00chall_author")
        + _make_png_chunk(b"IDAT", idat)
        + _make_png_chunk(b"IEND", b"")
    )


def test_png_lsb_and_trailing_eof(tmp_path: Path) -> None:
    png_path = tmp_path / "steg.png"
    png_bytes = _build_lsb_png(b"CTF{lsb_hidden_flag}\x00") + b"EXTRA_CTF{after_iend}"
    png_path.write_bytes(png_bytes)

    findings = inspect_png(png_path, FlagMatcher(prefix="CTF"))
    candidates = {f.flag_candidate for f in findings if f.flag_candidate}
    assert "CTF{lsb_hidden_flag}" in candidates
    assert "CTF{after_iend}" in candidates


def test_pcap_extraction(tmp_path: Path) -> None:
    pcap_path = tmp_path / "capture.pcap"
    global_hdr = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    payload = b"GET /flag HTTP/1.1\r\nX-Flag: CTF{pcap_stream_found}\r\n\r\n"
    pkt_hdr = struct.pack("<IIII", 1000, 0, len(payload), len(payload))
    pcap_path.write_bytes(global_hdr + pkt_hdr + payload)

    findings = inspect_pcap(pcap_path, FlagMatcher(prefix="CTF"))
    assert any(f.flag_candidate == "CTF{pcap_stream_found}" for f in findings)

    matcher = FlagMatcher(prefix="CTF")
    art, _ = triage_file(pcap_path, matcher)
    ctx = ChallengeContext(files=[pcap_path], artifacts=[art], flag_prefix="CTF")
    res = ForensicsPlugin().run(ctx)
    assert any(f.flag_candidate == "CTF{pcap_stream_found}" for f in res.findings)


def test_png_ihdr_crc_dimension_recovery(tmp_path: Path) -> None:
    # Build valid PNG 64x480 then tamper height in IHDR to 48 without updating CRC
    ihdr_true = struct.pack(">IIBBBBB", 64, 480, 8, 2, 0, 0, 0)
    ihdr_crc = zlib.crc32(b"IHDR" + ihdr_true) & 0xFFFFFFFF
    ihdr_tampered = struct.pack(">IIBBBBB", 64, 48, 8, 2, 0, 0, 0)
    png_bytes = (
        b"\x89PNG\r\n\x1a\n"
        + struct.pack(">I", 13)
        + b"IHDR"
        + ihdr_tampered
        + struct.pack(">I", ihdr_crc)
        + _make_png_chunk(b"IEND", b"")
    )
    p = tmp_path / "cropped.png"
    p.write_bytes(png_bytes)
    findings = inspect_png(p, FlagMatcher(prefix="CTF"))
    assert any(f.data.get("recovered_size") == (64, 480) for f in findings)


def test_wav_lsb_and_gif_and_pcapng(tmp_path: Path) -> None:
    # WAV 16-bit PCM LSB
    secret = b"CTF{wav_lsb_ok}\x00"
    bits = [(byte >> shift) & 1 for byte in secret for shift in range(7, -1, -1)]
    samples = [0x1000 | b for b in bits]
    pcm = struct.pack(f"<{len(samples)}h", *samples)
    fmt = struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16)
    riff_body = b"WAVE" + b"fmt " + struct.pack("<I", len(fmt)) + fmt + b"data" + struct.pack("<I", len(pcm)) + pcm
    wav_p = tmp_path / "audio.wav"
    wav_p.write_bytes(b"RIFF" + struct.pack("<I", len(riff_body)) + riff_body)
    assert any(f.flag_candidate == "CTF{wav_lsb_ok}" for f in inspect_wav(wav_p, FlagMatcher(prefix="CTF")))

    # GIF comment
    comment = b"CTF{gif_comment}"
    gif_p = tmp_path / "anim.gif"
    gif_p.write_bytes(b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x21\xfe" + bytes([len(comment)]) + comment + b"\x00\x3b")
    assert any(f.flag_candidate == "CTF{gif_comment}" for f in inspect_gif(gif_p, FlagMatcher(prefix="CTF")))

    # PCAPNG EPB
    pkt = b"GET / HTTP/1.1\r\nX-Secret: CTF{pcapng_win}\r\n\r\n"
    pad = (-len(pkt)) % 4
    epb_body = struct.pack("<IIIII", 0, 0, 0, len(pkt), len(pkt)) + pkt + (b"\x00" * pad)
    epb_len = 12 + len(epb_body)
    epb = struct.pack("<II", 6, epb_len) + epb_body + struct.pack("<I", epb_len)
    shb = struct.pack("<II", 0x0A0D0D0A, 28) + b"\x4d\x3c\x2b\x1a\x01\x00\x00\x00" + b"\xff" * 8 + struct.pack("<I", 28)
    pcapng_p = tmp_path / "trace.pcapng"
    pcapng_p.write_bytes(shb + epb)
    assert any(f.flag_candidate == "CTF{pcapng_win}" for f in inspect_pcapng(pcapng_p, FlagMatcher(prefix="CTF")))
