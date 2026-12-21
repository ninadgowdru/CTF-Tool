"""Tests for OsintPlugin: EXIF GPS, PDF/Office metadata, Snowflakes, UUIDv1, and Git history."""

from __future__ import annotations

import base64
import struct
import subprocess
import zipfile
import zlib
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
    parse_eml_osint,
    parse_image_osint_metadata,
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
    assert d_meta["doc_creator"] == "CTF{docx_creator}"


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


def test_png_exif_webp_xmp_and_exif_b64_thumbnail(tmp_path: Path) -> None:
    # 1. PNG with eXIf chunk
    ihdr = struct.pack(">IIBBBBB", 10, 10, 8, 2, 0, 0, 0)
    def ck(t: bytes, b: bytes) -> bytes:
        return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xFFFFFFFF)

    b64_flag = base64.b64encode(b"CTF{exif_b64}").decode().encode() + b"\x00"
    # Minimal TIFF: 1 entry Make=b64_flag + next_ifd pointing to thumbnail offset/length
    tiff = bytearray(b"II*\x00\x08\x00\x00\x00")
    ifd0 = struct.pack("<H", 1) + struct.pack("<HHII", 0x010F, 2, len(b64_flag), 26) + struct.pack("<I", 26 + len(b64_flag))
    ifd1_off = 26 + len(b64_flag)
    thumb_off = ifd1_off + 30
    ifd1 = struct.pack("<H", 2) + struct.pack("<HHII", 0x0201, 4, 1, thumb_off) + struct.pack("<HHII", 0x0202, 4, 1, 16) + struct.pack("<I", 0)
    tiff_bytes = bytes(tiff) + ifd0 + b64_flag + ifd1 + (b"\xff\xd8" + b"\x00" * 12 + b"\xff\xd9")

    png_p = tmp_path / "cam.png"
    png_p.write_bytes(b"\x89PNG\r\n\x1a\n" + ck(b"IHDR", ihdr) + ck(b"eXIf", tiff_bytes) + ck(b"IEND", b""))
    art, _ = triage_file(png_p, FlagMatcher(prefix="CTF"))
    res = OsintPlugin().run(ChallengeContext(files=[png_p], artifacts=[art], flag_prefix="CTF"))
    titles = {f.title for f in res.findings}
    assert any("Base64 decoded in metadata" in t for t in titles)
    assert "Embedded EXIF IFD1 thumbnail detected" in titles
    assert any(f.flag_candidate == "CTF{exif_b64}" for f in res.findings)

    # 2. WebP with XMP chunk
    xmp = (
        b'<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        b'<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
        b'xmlns:photoshop="http://ns.adobe.com/photoshop/1.0/">'
        b'<rdf:Description photoshop:City="Zurich" photoshop:Country="Switzerland"/></rdf:RDF></x:xmpmeta>'
    )
    webp_body = b"WEBP" + b"XMP " + struct.pack("<I", len(xmp)) + xmp + (b"\x00" if len(xmp) % 2 else b"")
    webp_p = tmp_path / "pic.webp"
    webp_p.write_bytes(b"RIFF" + struct.pack("<I", len(webp_body)) + webp_body)
    w_meta = parse_image_osint_metadata(webp_p.read_bytes(), "WebP image (RIFF)")
    assert w_meta["xmp_city"] == "Zurich"
    assert w_meta["xmp_country"] == "Switzerland"


def test_eml_pdf_utf16_docx_comments_and_multi_geo(tmp_path: Path) -> None:
    # 1. .eml with Received IP, X-header, and Base64 body
    b64_body = base64.b64encode(b"Meet at 51.5007, -0.1246 and 48.8584, 2.2945 flag CTF{eml_osint}").decode()
    eml = tmp_path / "clue.eml"
    eml.write_text(
        "From: Suspect <suspect@osint.example>\n"
        "To: Analyst <analyst@osint.example>\n"
        "Subject: Rendezvous\n"
        "Received: from relay.internal ([198.51.100.77]) by mx.example\n"
        "X-Clue: Look closely\n"
        "Content-Type: text/plain; charset=utf-8\n"
        "Content-Transfer-Encoding: base64\n\n"
        + b64_body,
        encoding="utf-8",
    )
    eml_findings = parse_eml_osint(eml, FlagMatcher(prefix="CTF"))
    assert any(f.flag_candidate == "CTF{eml_osint}" for f in eml_findings)
    coord_findings = [f for f in eml_findings if "Decimal GPS coordinates" in f.title]
    assert len(coord_findings) == 2

    # 2. PDF UTF-16BE Author + DOCX comments & external hyperlink
    utf16_author = (b"\xfe\xff" + "CTF{pdf_utf16}".encode("utf-16-be")).hex()
    pdf2 = tmp_path / "u16.pdf"
    pdf2.write_bytes(f"%PDF-1.5\n<< /Author <{utf16_author}> >>\n%%EOF".encode())
    assert parse_document_metadata(pdf2)["pdf_author"] == "CTF{pdf_utf16}"

    docx2 = tmp_path / "comments.docx"
    with zipfile.ZipFile(docx2, "w") as zf:
        zf.writestr(
            "word/comments.xml",
            '<?xml version="1.0"?><w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:comment w:author="Bob"><w:p><w:r><w:t>Hidden clue</w:t></w:r></w:p></w:comment></w:comments>',
        )
        zf.writestr(
            "word/_rels/document.xml.rels",
            '<?xml version="1.0"?><Relationships><Relationship Id="rId1" Target="https://osint.example/leak"/></Relationships>',
        )
    d2_meta = parse_document_metadata(docx2)
    assert "Bob: Hidden clue" in d2_meta["doc_comments"]
    assert "https://osint.example/leak" in d2_meta["doc_hyperlinks"]

    # 3. Multi-Snowflake + DDM + W3W + PlusCode + MGRS + SSH key + Phone + Map URL
    multi = (
        "IDs: 1050000000000000000 and 1150000000000000000\n"
        "DDM: N 48 51.500, E 2 17.667\n"
        "Map: https://maps.google.com/?q=35.6586,139.7454\n"
        "W3W: ///filled.count.soap Plus: 8FW4V75V+8Q MGRS: 31UDQ4825111932\n"
        "Phone: +442079460958\n"
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyDataHere alice@jumpbox\n"
    )
    m_findings = extract_osint_entities(multi, FlagMatcher(prefix="CTF"), "multi.txt")
    m_titles = [f.title for f in m_findings]
    assert sum(1 for t in m_titles if t.startswith("Snowflake ID decoded")) == 2
    assert "DDM GPS coordinates converted" in m_titles
    assert "Map URL coordinates extracted" in m_titles
    assert "What3Words locations detected" in m_titles
    assert "Plus Codes (Open Location Code) detected" in m_titles
    assert "MGRS grid coordinates detected" in m_titles
    assert "SSH public key detected" in m_titles
    assert "International phone numbers extracted" in m_titles


def test_iptc_app13_makernote_and_bssid(tmp_path: Path) -> None:
    # Build JPEG with APP13 8BIM IPTC (City=Milan, Country=Italy) + APP1 EXIF MakerNote + BSSID in comment
    iptc_recs = (
        b"\x1c\x02\x5a" + struct.pack(">H", 5) + b"Milan"
        + b"\x1c\x02\x65" + struct.pack(">H", 5) + b"Italy"
    )
    app13_body = b"Photoshop 3.0\x008BIM\x04\x04\x00\x00" + struct.pack(">I", len(iptc_recs)) + iptc_recs
    app13 = b"\xff\xed" + struct.pack(">H", len(app13_body) + 2) + app13_body

    # EXIF with MakerNote containing ASCII camera ID & BSSID
    maker = b"\x00\x01\x02\x03CAM_HOST_01 00:11:22:33:44:55\x00"
    tiff = bytearray(b"II*\x00\x08\x00\x00\x00")
    # IFD0: 1 entry ExifIFD pointer (0x8769) at offset 26
    ifd0 = struct.pack("<H", 1) + struct.pack("<HHII", 0x8769, 4, 1, 26) + struct.pack("<I", 0)
    # ExifIFD at 26: 1 entry MakerNote (0x927C, type=7) at offset 44
    exif_ifd = struct.pack("<H", 1) + struct.pack("<HHII", 0x927C, 7, len(maker), 44) + struct.pack("<I", 0)
    tiff_bytes = bytes(tiff) + ifd0 + exif_ifd + maker
    app1 = b"\xff\xe1" + struct.pack(">H", len(tiff_bytes) + 8) + b"Exif\x00\x00" + tiff_bytes

    jpg = tmp_path / "cctv.jpg"
    jpg.write_bytes(b"\xff\xd8" + app1 + app13 + b"\xff\xd9")

    meta = parse_jpeg_osint_metadata(jpg.read_bytes())
    assert meta["iptc_city"] == "Milan"
    assert meta["iptc_country"] == "Italy"
    assert "CAM_HOST_01 00:11:22:33:44:55" in meta["MakerNote"]

    bssid_findings = extract_osint_entities("AP BSSID aa:bb:cc:dd:ee:ff", FlagMatcher(), "wifi.txt")
    assert any("WiGLE pivot" in f.title for f in bssid_findings)
