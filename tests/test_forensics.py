"""Tests for ForensicsPlugin (PNG chunks, LSB extraction, trailing EOF, PCAP)."""

from __future__ import annotations

import sqlite3
import struct
import zipfile
import zlib
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.triage import triage_file
from ctf_tool.plugins.forensics import (
    ForensicsPlugin,
    inspect_bmp_lsb,
    inspect_carved_embedded,
    inspect_disk_or_sqlite,
    inspect_gif,
    inspect_memory_dump,
    inspect_pcap,
    inspect_pcapng,
    inspect_png,
    inspect_text_stego,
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


def test_pcap_dns_icmp_usb_hid(tmp_path: Path) -> None:
    matcher = FlagMatcher(prefix="CTF")

    # 1. PCAP with Ethernet -> IPv4 -> UDP:53 DNS hex subdomain exfiltration + ICMP Echo
    def _eth_ipv4(proto: int, l4: bytes) -> bytes:
        eth = b"\x00" * 12 + b"\x08\x00"
        ip = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(l4), 1, 0, 64, proto, 0, 0x0A000001, 0x08080808)
        return eth + ip + l4

    def _dns_query(lbl: str) -> bytes:
        qname = b"".join(bytes([len(p)]) + p.encode() for p in f"{lbl}.exfil.local".split(".")) + b"\x00"
        dns = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
        udp = struct.pack(">HHHH", 12345, 53, 8 + len(dns), 0)
        return _eth_ipv4(17, udp + dns)

    flag_hex = b"CTF{dns_exfil_ok}".hex()
    p1 = _dns_query(flag_hex[:16])
    p2 = _dns_query(flag_hex[16:])
    icmp_pkt = _eth_ipv4(1, struct.pack(">BBHHH", 8, 0, 0, 1, 1) + b"CTF{icmp_win}")

    pcap_p = tmp_path / "exfil.pcap"
    gh = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    recs = b"".join(struct.pack("<IIII", 1, i, len(pk), len(pk)) + pk for i, pk in enumerate((p1, p2, icmp_pkt)))
    pcap_p.write_bytes(gh + recs)
    hits = inspect_pcap(pcap_p, matcher)
    flags = {f.flag_candidate for f in hits if f.flag_candidate}
    assert {"CTF{dns_exfil_ok}", "CTF{icmp_win}"} <= flags

    # 2. USB HID keyboard PCAP (linktype 220 = USBPcap): "ctf{hid}"
    hid_reports = [
        bytes([0x02, 0, 0x06, 0, 0, 0, 0, 0]),  # C
        bytes([0x02, 0, 0x17, 0, 0, 0, 0, 0]),  # T
        bytes([0x02, 0, 0x09, 0, 0, 0, 0, 0]),  # F
        bytes([0x02, 0, 0x2F, 0, 0, 0, 0, 0]),  # {
        bytes([0x00, 0, 0x0B, 0, 0, 0, 0, 0]),  # h
        bytes([0x00, 0, 0x0C, 0, 0, 0, 0, 0]),  # i
        bytes([0x00, 0, 0x07, 0, 0, 0, 0, 0]),  # d
        bytes([0x02, 0, 0x30, 0, 0, 0, 0, 0]),  # }
    ]
    usb_pcap = tmp_path / "usb.pcap"
    gh_usb = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 220)
    usb_recs = b"".join(struct.pack("<IIII", 1, i, 27 + len(r), 27 + len(r)) + b"\x00" * 27 + r for i, r in enumerate(hid_reports))
    usb_pcap.write_bytes(gh_usb + usb_recs)
    assert any(f.flag_candidate == "CTF{hid}" for f in inspect_pcap(usb_pcap, matcher))


def test_bmp_unicode_carving_sqlite_disk_and_memory(tmp_path: Path) -> None:
    matcher = FlagMatcher(prefix="CTF")

    # 1. BMP LSB
    sec = b"CTF{bmp_lsb_ok}\x00"
    bits = [(byte >> shift) & 1 for byte in sec for shift in range(7, -1, -1)]
    pix = bytes(0x80 | b for b in bits) + b"\x80" * 16
    bmp_p = tmp_path / "img.bmp"
    bmp_hdr = b"BM" + struct.pack("<IHHI", 54 + len(pix), 0, 0, 54) + struct.pack("<IIIHHIIIIII", 40, 8, 8, 1, 24, 0, len(pix), 0, 0, 0, 0)
    bmp_p.write_bytes(bmp_hdr + pix)
    assert any(f.flag_candidate == "CTF{bmp_lsb_ok}" for f in inspect_bmp_lsb(bmp_p, matcher))

    # 2. Zero-width Unicode steg
    zw = "".join("\u200b" if ((byte >> shift) & 1) == 0 else "\u200c" for byte in b"CTF{zw_steg}" for shift in range(7, -1, -1))
    assert any(f.flag_candidate == "CTF{zw_steg}" for f in inspect_text_stego(f"Hello{zw}World", matcher, "msg.txt"))

    # 3. Carved embedded ZIP inside PNG carrier
    zp = tmp_path / "inner.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("secret.txt", "CTF{carved_zip_win}")
    carrier = tmp_path / "poly.png"
    carrier.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 16 + zp.read_bytes())
    art, _ = triage_file(carrier, matcher)
    carve_out = tmp_path / "carved"
    c_hits = inspect_carved_embedded(carrier, art, matcher, carve_dir=carve_out)
    assert any(f.flag_candidate == "CTF{carved_zip_win}" for f in c_hits)
    assert any(carve_out.iterdir())

    # 4. SQLite DB + MBR/ext4 disk + Memory dump
    db_p = tmp_path / "chall.db"
    with sqlite3.connect(db_p) as conn:
        conn.execute("CREATE TABLE notes (id INT, body TEXT)")
        conn.execute("INSERT INTO notes VALUES (1, 'CTF{sqlite_row_win}')")
        conn.commit()
    assert any(f.flag_candidate == "CTF{sqlite_row_win}" for f in inspect_disk_or_sqlite(db_p, matcher))

    disk_p = tmp_path / "disk.img"
    disk = bytearray(2048)
    disk[510:512] = b"\x55\xaa"
    disk[0x438:0x43A] = b"\x53\xef"
    disk_p.write_bytes(bytes(disk))
    d_hits = inspect_disk_or_sqlite(disk_p, matcher)
    assert d_hits and "ext2/ext3/ext4" in d_hits[0].detail

    mem_p = tmp_path / "ram.vmem"
    mem_p.write_bytes(b"PAGEDU64" + b"\x00" * 64 + b"FLAG=CTF{mem_dump_ok}\x00")
    m_hits = inspect_memory_dump(mem_p, matcher)
    assert any(f.flag_candidate == "CTF{mem_dump_ok}" for f in m_hits)
