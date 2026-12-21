"""Tests for OsintPlugin: EXIF GPS, PDF/Office metadata, Snowflakes, UUIDv1, and Git history."""

from __future__ import annotations

import struct
import subprocess
import zipfile
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.triage import triage_file
from ctf_tool.plugins.osint import (
    OsintPlugin,
    decode_snowflake_id,
    decode_uuid_v1,
    extract_osint_entities,
    inspect_git_repo,
    parse_document_metadata,
    parse_jpeg_osint_metadata,
)


def _build_jpeg_with_exif_gps() -> bytes:
    # Build little-endian TIFF with IFD0 (Make, Artist, GPSInfoPtr) and GPS IFD
    # TIFF header: II*\x00 + offset 8
    tiff = bytearray(b"II*\x00\x08\x00\x00\x00")
    # IFD0 starts at 8: 3 entries (2 + 3*12 + 4 = 42 bytes -> ends at 50)
    ifd0_start = 8
    gps_ifd_off = 80
    str_make_off = 50
    str_artist_off = 60

    make_bytes = b"Canon\x00"       # len 6
    artist_bytes = b"osint_user\x00"  # len 11

    ifd0 = bytearray()
    ifd0 += struct.pack("<H", 3)
    # 0x010F Make (ASCII=2)
    ifd0 += struct.pack("<HHII", 0x010F, 2, len(make_bytes), str_make_off)
    # 0x013B Artist (ASCII=2)
    ifd0 += struct.pack("<HHII", 0x013B, 2, len(artist_bytes), str_artist_off)
    # 0x8825 GPSInfoIFD (LONG=4)
    ifd0 += struct.pack("<HHII", 0x8825, 4, 1, gps_ifd_off)
    ifd0 += struct.pack("<I", 0)  # next IFD

    tiff += ifd0
    tiff.extend(b"\x00" * (str_make_off - len(tiff)))
    tiff += make_bytes
    tiff.extend(b"\x00" * (str_artist_off - len(tiff)))
    tiff += artist_bytes
    tiff.extend(b"\x00" * (gps_ifd_off - len(tiff)))

    # GPS IFD: 4 entries (2 + 4*12 + 4 = 54 bytes -> data starts at 80 + 54 = 134)
    lat_data_off = gps_ifd_off + 54
    lon_data_off = lat_data_off + 24

    gps_ifd = bytearray()
    gps_ifd += struct.pack("<H", 4)
    # 0x0001 GPSLatitudeRef ('N\x00\x00\x00')
    gps_ifd += struct.pack("<HHI4s", 0x0001, 2, 2, b"N\x00\x00\x00")
    # 0x0002 GPSLatitude (3 RATIONALs)
    gps_ifd += struct.pack("<HHII", 0x0002, 5, 3, lat_data_off)
    # 0x0003 GPSLongitudeRef ('E\x00\x00\x00')
    gps_ifd += struct.pack("<HHI4s", 0x0003, 2, 2, b"E\x00\x00\x00")
    # 0x0004 GPSLongitude (3 RATIONALs)
    gps_ifd += struct.pack("<HHII", 0x0004, 5, 3, lon_data_off)
    gps_ifd += struct.pack("<I", 0)

    tiff += gps_ifd
    # 48 deg, 51 min, 30 sec -> 48.858333
    tiff += struct.pack("<IIIIII", 48, 1, 51, 1, 30, 1)
    # 2 deg, 17 min, 40 sec -> 2.294444
    tiff += struct.pack("<IIIIII", 2, 1, 17, 1, 40, 1)

    app1_payload = b"Exif\x00\x00" + bytes(tiff)
    app1 = b"\xff\xe1" + struct.pack(">H", len(app1_payload) + 2) + app1_payload
    com_txt = b"camera_clue_comment"
    com = b"\xff\xfe" + struct.pack(">H", len(com_txt) + 2) + com_txt
    return b"\xff\xd8" + app1 + com + b"\xff\xd9"


def test_jpeg_exif_gps_and_plugin(tmp_path: Path) -> None:
    jpg = tmp_path / "photo.jpg"
    jpg.write_bytes(_build_jpeg_with_exif_gps())
    meta = parse_jpeg_osint_metadata(jpg.read_bytes())
    assert meta["Make"] == "Canon"
    assert meta["Artist"] == "osint_user"
    lat, lon = meta["decimal_gps"]
    assert abs(lat - 48.858333) < 0.001
    assert abs(lon - 2.294444) < 0.001
    assert "camera_clue_comment" in meta["jpeg_comments"]

    art, _ = triage_file(jpg, FlagMatcher(prefix="CTF"))
    res = OsintPlugin().run(ChallengeContext(files=[jpg], artifacts=[art], flag_prefix="CTF"))
    assert res.ran
    assert any("EXIF GPS coordinates recovered" in f.title for f in res.findings)


def test_pdf_and_office_metadata(tmp_path: Path) -> None:
    pdf = tmp_path / "report.pdf"
    pdf.write_bytes(b"%PDF-1.4\n1 0 obj\n<< /Author (CTF{pdf_meta}) /Creator (LibreOffice) >>\nendobj\n%%EOF")
    p_meta = parse_document_metadata(pdf)
    assert p_meta["pdf_author"] == "CTF{pdf_meta}"

    docx = tmp_path / "doc.docx"
    with zipfile.ZipFile(docx, "w") as zf:
        zf.writestr(
            "docProps/core.xml",
            '<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>CTF{docx_creator}</dc:creator></cp:coreProperties>',
        )
    d_meta = parse_document_metadata(docx)
    assert d_meta["office_creator"] == "CTF{docx_creator}"


def test_entities_snowflake_and_uuidv1() -> None:
    sf = decode_snowflake_id("1050000000000000000")
    assert sf is not None and "discord_utc" in sf

    u1 = decode_uuid_v1("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
    assert u1 is not None and u1["node_mac"] == "00:c0:4f:d4:30:c8"

    sample = (
        "Contact @chal_handle or alice@example.com at 48°51'30.0\"N 2°17'40.0\"E "
        "id 1050000000000000000 uuid 6ba7b810-9dad-11d1-80b4-00c04fd430c8"
    )
    findings = extract_osint_entities(sample, FlagMatcher(prefix="CTF"), "notes.txt")
    titles = {f.title for f in findings}
    assert "Email addresses extracted" in titles
    assert "Social / username handles extracted" in titles
    assert "DMS GPS coordinates converted" in titles
    assert any(t.startswith("Snowflake ID decoded") for t in titles)
    assert any(t.startswith("UUIDv1 timestamp/MAC decoded") for t in titles)


def test_git_history_inspection(tmp_path: Path) -> None:
    repo = tmp_path / "leak_repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "CTFBot"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "bot@example.com"], cwd=repo, check=True, capture_output=True)
    (repo / "README.md").write_text("hi", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init CTF{git_log_osint}"], cwd=repo, check=True, capture_output=True)

    findings = inspect_git_repo(repo, FlagMatcher(prefix="CTF"))
    assert any(f.flag_candidate == "CTF{git_log_osint}" for f in findings)
