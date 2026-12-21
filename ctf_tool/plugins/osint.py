"""OSINT plugin: EXIF/GPS/XMP (JPEG/PNG/WebP/TIFF), PDF/Office/EML metadata, geo formats, Snowflakes/UUIDv1, Git, and passive DNS/RDAP/CT/Wayback."""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import email
import email.policy
import json
import re
import struct
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import Any

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_HANDLE_RE = re.compile(r"(?<![A-Za-z0-9._%+-])@[A-Za-z0-9_]{3,32}\b")
_COORD_DEC_RE = re.compile(
    r"(?<![0-9.-])(-?(?:[1-8]?\d(?:\.\d{3,})|90\.0+))\s*,\s*(-?(?:1[0-7]\d(?:\.\d{3,})|[1-9]?\d(?:\.\d{3,})|180\.0+))(?![0-9.])"
)
_COORD_DMS_RE = re.compile(
    r"""(\d{1,3})°\s*(\d{1,2})['′]\s*(\d{1,2}(?:\.\d+)?)["″]?\s*([NS])[,\s]+(\d{1,3})°\s*(\d{1,2})['′]\s*(\d{1,2}(?:\.\d+)?)["″]?\s*([EW])"""
)
_COORD_DDM_RE = re.compile(
    r"""\b([NS])\s*(\d{1,2})[°\s]+(\d{1,2}\.\d+)'?\s*[,;\s]+([EW])\s*(\d{1,3})[°\s]+(\d{1,2}\.\d+)'?\b""",
    re.IGNORECASE,
)
_MAP_URL_COORD_RE = re.compile(
    r"(?:@|[?&](?:q|ll|query)=)(-?\d{1,2}\.\d{3,}),(-?\d{1,3}\.\d{3,})"
)
_W3W_RE = re.compile(r"///([a-z]{2,}\.[a-z]{2,}\.[a-z]{2,})\b")
_PLUS_CODE_RE = re.compile(r"\b([23456789CFGHJMPQRVWX]{4,8}\+[23456789CFGHJMPQRVWX]{2,4})\b")
_MGRS_RE = re.compile(r"\b(\d{1,2}[C-HJ-NP-X][A-HJ-NP-Z]{2}\s?(?:\d{4}|\d{6}|\d{8}|\d{10}))\b")
_SNOWFLAKE_RE = re.compile(r"(?<![0-9a-fA-FxX])\b(\d{17,19})\b(?![0-9a-fA-F])")
_UUID_V1_RE = re.compile(
    r"\b([0-9a-fA-F]{8})-([0-9a-fA-F]{4})-(1[0-9a-fA-F]{3})-([89abAB][0-9a-fA-F]{3})-([0-9a-fA-F]{12})\b"
)
_ETH_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_BTC_RE = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_SSH_PUB_RE = re.compile(r"\b(ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/=]{16,}(?:\s+([^\s\r\n]+))?")
_PHONE_RE = re.compile(r"(?<![0-9])(\+[1-9]\d{6,14})\b")
_MAC_BSSID_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")

_IFD0_TAGS = {
    0x000B: "ProcessingSoftware",
    0x010D: "DocumentName",
    0x010E: "ImageDescription",
    0x010F: "Make",
    0x0110: "Model",
    0x0131: "Software",
    0x0132: "DateTime",
    0x013B: "Artist",
    0x013C: "HostComputer",
    0x8298: "Copyright",
}

_EXIF_TAGS = {
    0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized",
    0x927C: "MakerNote",
    0x9286: "UserComment",
    0xA420: "ImageUniqueID",
    0xA430: "CameraOwnerName",
    0xA431: "BodySerialNumber",
    0xA434: "LensModel",
    0xA435: "LensSerialNumber",
}

_GPS_TAGS = {
    0x0001: "GPSLatitudeRef",
    0x0002: "GPSLatitude",
    0x0003: "GPSLongitudeRef",
    0x0004: "GPSLongitude",
    0x0005: "GPSAltitudeRef",
    0x0006: "GPSAltitude",
    0x0007: "GPSTimeStamp",
    0x001D: "GPSDateStamp",
}

_TIFF_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}

_XMP_INTERESTING_TAGS = {
    "creator", "creatortool", "city", "country", "state", "datecreated",
    "createdate", "modifydate", "description", "title", "rights",
    "gpslatitude", "gpslongitude", "make", "model", "label",
}


def _coord_links(lat: float, lon: float) -> str:
    return (
        f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon} | "
        f"https://maps.google.com/?q={lat},{lon}"
    )


def _read_tiff_value(
    tiff: bytes, endian: str, ftype: int, count: int, val_offset_bytes: bytes
) -> Any:
    unit = _TIFF_TYPE_SIZES.get(ftype)
    if not unit or count <= 0 or count > 4096:
        return None
    total = unit * count
    if total <= 4:
        raw = val_offset_bytes[:total]
    else:
        off = struct.unpack(f"{endian}I", val_offset_bytes)[0]
        if off + total > len(tiff):
            return None
        raw = tiff[off : off + total]

    if ftype == 2:
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    if ftype in (1, 7):
        if raw.startswith(b"ASCII\x00\x00\x00"):
            return raw[8:].decode("ascii", errors="replace").strip("\x00 ")
        if raw.startswith(b"UNICODE\x00"):
            dec = "utf-16-le" if endian == "<" else "utf-16-be"
            return raw[8:].decode(dec, errors="replace").strip("\x00 ")
        if len(raw) > 16 and any(b < 9 or b > 126 for b in raw[:16]):
            ascii_runs = [
                m.group(0).decode("ascii", errors="ignore").strip()
                for m in re.finditer(rb"[\x20-\x7e]{4,}", raw)
            ]
            cleaned = [r for r in ascii_runs if r]
            return " | ".join(cleaned[:10]) if cleaned else None
        return raw.decode("utf-8", errors="replace").strip("\x00 ")
    if ftype == 3:
        vals = struct.unpack(f"{endian}{count}H", raw)
        return vals[0] if count == 1 else list(vals)
    if ftype == 4:
        vals = struct.unpack(f"{endian}{count}I", raw)
        return vals[0] if count == 1 else list(vals)
    if ftype == 5:
        rats = []
        for i in range(count):
            num, den = struct.unpack(f"{endian}II", raw[i * 8 : (i + 1) * 8])
            rats.append(num / den if den else 0.0)
        return rats[0] if count == 1 else rats
    return None


def _parse_ifd(
    tiff: bytes, endian: str, offset: int, tag_map: dict[int, str]
) -> tuple[dict[str, Any], dict[int, int], int]:
    out: dict[str, Any] = {}
    sub_ptrs: dict[int, int] = {}
    if offset <= 0 or offset + 2 > len(tiff):
        return out, sub_ptrs, 0
    count = struct.unpack(f"{endian}H", tiff[offset : offset + 2])[0]
    pos = offset + 2
    for _ in range(min(count, 256)):
        if pos + 12 > len(tiff):
            break
        tag, ftype, val_count = struct.unpack(f"{endian}HHI", tiff[pos : pos + 8])
        val_bytes = tiff[pos + 8 : pos + 12]
        pos += 12
        if tag in (0x8769, 0x8825, 0x0201, 0x0202):
            sub_ptrs[tag] = struct.unpack(f"{endian}I", val_bytes)[0]
            if tag not in tag_map:
                continue
        if tag in tag_map:
            val = _read_tiff_value(tiff, endian, ftype, val_count, val_bytes)
            if val not in (None, ""):
                out[tag_map[tag]] = val
    next_ifd = 0
    if pos + 4 <= len(tiff):
        next_ifd = struct.unpack(f"{endian}I", tiff[pos : pos + 4])[0]
    return out, sub_ptrs, next_ifd


def _dms_to_decimal(dms: list[float], ref: str) -> float | None:
    if len(dms) != 3:
        return None
    dec = dms[0] + dms[1] / 60.0 + dms[2] / 3600.0
    if ref.upper() in ("S", "W"):
        dec = -dec
    return round(dec, 6)


def _parse_tiff_exif(tiff: bytes) -> dict[str, Any]:
    """Parse raw TIFF EXIF blob (from JPEG APP1, PNG eXIf, WebP EXIF, or standalone TIFF)."""
    meta: dict[str, Any] = {}
    if len(tiff) < 8:
        return meta
    endian = "<" if tiff[:2] == b"II" else (">" if tiff[:2] == b"MM" else "")
    if not endian:
        return meta
    ifd0_off = struct.unpack(f"{endian}I", tiff[4:8])[0]
    ifd0, ptrs, next_ifd = _parse_ifd(tiff, endian, ifd0_off, _IFD0_TAGS)
    meta.update(ifd0)
    if 0x8769 in ptrs:
        exif_data, _, _ = _parse_ifd(tiff, endian, ptrs[0x8769], _EXIF_TAGS)
        meta.update(exif_data)
    if 0x8825 in ptrs:
        gps_data, _, _ = _parse_ifd(tiff, endian, ptrs[0x8825], _GPS_TAGS)
        meta.update(gps_data)
        lat_v = gps_data.get("GPSLatitude")
        lon_v = gps_data.get("GPSLongitude")
        lat_r = str(gps_data.get("GPSLatitudeRef", "N"))
        lon_r = str(gps_data.get("GPSLongitudeRef", "E"))
        if isinstance(lat_v, list) and isinstance(lon_v, list):
            lat = _dms_to_decimal(lat_v, lat_r)
            lon = _dms_to_decimal(lon_v, lon_r)
            if lat is not None and lon is not None:
                meta["decimal_gps"] = (lat, lon)
    if next_ifd:
        _, thumb_ptrs, _ = _parse_ifd(tiff, endian, next_ifd, {})
        if 0x0201 in thumb_ptrs and 0x0202 in thumb_ptrs:
            t_off, t_len = thumb_ptrs[0x0201], thumb_ptrs[0x0202]
            if t_len > 0 and t_off + t_len <= len(tiff):
                meta["exif_thumbnail"] = {"offset": t_off, "length": t_len}
    return meta


def _parse_xmp_xml(raw_xml: str) -> dict[str, Any]:
    """Extract high-signal OSINT tags and attributes from XMP XML blocks."""
    out: dict[str, Any] = {}
    start = raw_xml.find("<x:xmpmeta")
    if start == -1:
        start = raw_xml.find("<rdf:RDF")
    end = raw_xml.find("</x:xmpmeta>")
    if end != -1:
        raw_xml = raw_xml[max(0, start) : end + len("</x:xmpmeta>")]
    elif start != -1:
        raw_xml = raw_xml[start:]
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError:
        return out

    for elem in root.iter():
        tag_name = elem.tag.split("}", 1)[-1].lower()
        if tag_name in _XMP_INTERESTING_TAGS and elem.text and elem.text.strip():
            out[f"xmp_{tag_name}"] = elem.text.strip()
        for attr_k, attr_v in elem.attrib.items():
            aname = attr_k.split("}", 1)[-1].lower()
            if aname in _XMP_INTERESTING_TAGS and attr_v.strip():
                out[f"xmp_{aname}"] = attr_v.strip()
    return out


_IPTC_DATASET_TAGS = {
    5: "iptc_object_name",
    25: "iptc_keywords",
    55: "iptc_date_created",
    80: "iptc_byline",
    90: "iptc_city",
    92: "iptc_sublocation",
    95: "iptc_state",
    100: "iptc_country_code",
    101: "iptc_country",
    105: "iptc_headline",
    115: "iptc_source",
    116: "iptc_copyright",
    120: "iptc_caption",
}


def _parse_iptc_app13(seg: bytes) -> dict[str, Any]:
    """Parse Photoshop APP13 8BIM IPTC-IIM metadata records."""
    out: dict[str, Any] = {}
    idx = seg.find(b"8BIM\x04\x04")
    if idx == -1:
        return out
    pos = idx + 6
    if pos >= len(seg):
        return out
    name_len = seg[pos]
    pos += 1 + name_len
    if (1 + name_len) % 2 == 1:
        pos += 1
    if pos + 4 > len(seg):
        return out
    res_size = struct.unpack(">I", seg[pos : pos + 4])[0]
    pos += 4
    end = min(len(seg), pos + res_size)
    while pos + 5 <= end:
        if seg[pos] != 0x1C:
            pos += 1
            continue
        rec, dataset = seg[pos + 1], seg[pos + 2]
        dlen = struct.unpack(">H", seg[pos + 3 : pos + 5])[0]
        pos += 5
        if pos + dlen > end:
            break
        val = seg[pos : pos + dlen].decode("utf-8", errors="replace").strip("\x00 ")
        pos += dlen
        if rec == 2 and dataset in _IPTC_DATASET_TAGS and val:
            key = _IPTC_DATASET_TAGS[dataset]
            if key in out:
                out[key] = f"{out[key]}, {val}"
            else:
                out[key] = val
    return out


def parse_jpeg_osint_metadata(data: bytes) -> dict[str, Any]:
    """Parse JPEG EXIF IFDs, GPS coordinates, XMP XML, thumbnail info, and COM comments."""
    meta: dict[str, Any] = {}
    if not data.startswith(b"\xff\xd8"):
        return meta

    pos = 2
    comments: list[str] = []
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker in (0xD9, 0xDA):
            break
        if marker == 0x00 or (0xD0 <= marker <= 0xD7):
            pos += 2
            continue
        seg_len = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
        seg_start = pos + 4
        seg_end = pos + 2 + seg_len
        if seg_end > len(data) or seg_len < 2:
            break
        seg = data[seg_start:seg_end]
        pos = seg_end

        if marker == 0xFE:
            txt = seg.decode("utf-8", errors="replace").strip()
            if txt:
                comments.append(txt)
        elif marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            meta.update(_parse_tiff_exif(seg[6:]))
        elif marker == 0xE1 and (b"<x:xmpmeta" in seg or b"http://ns.adobe.com/xap/1.0/" in seg):
            xmp_str = seg.decode("utf-8", errors="replace")
            meta.update(_parse_xmp_xml(xmp_str))
        elif marker == 0xED and b"8BIM" in seg:
            meta.update(_parse_iptc_app13(seg))

    if comments:
        meta["jpeg_comments"] = comments
    return meta


def parse_image_osint_metadata(data: bytes, magic_type: str) -> dict[str, Any]:
    """Unified EXIF/XMP/comment extractor across JPEG, PNG (eXIf/XMP), WebP, and TIFF."""
    if "JPEG" in magic_type:
        return parse_jpeg_osint_metadata(data)

    meta: dict[str, Any] = {}
    if "TIFF" in magic_type:
        return _parse_tiff_exif(data)

    if "PNG" in magic_type and data.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        while pos + 8 <= len(data):
            length = struct.unpack(">I", data[pos : pos + 4])[0]
            ctype = data[pos + 4 : pos + 8]
            cstart = pos + 8
            cend = cstart + length
            if cend + 4 > len(data):
                break
            cdata = data[cstart:cend]
            pos = cend + 4
            if ctype == b"eXIf":
                meta.update(_parse_tiff_exif(cdata))
            elif ctype in (b"tEXt", b"iTXt", b"zTXt"):
                txt = cdata.decode("latin-1", errors="replace")
                if ctype == b"zTXt" and b"\x00\x00" in cdata:
                    key_b, comp = cdata.split(b"\x00\x00", 1)
                    try:
                        txt = key_b.decode("latin-1") + "\x00" + zlib.decompress(comp).decode("utf-8", errors="replace")
                    except zlib.error:
                        pass
                if "<x:xmpmeta" in txt or "<rdf:RDF" in txt:
                    meta.update(_parse_xmp_xml(txt))
            elif ctype == b"IEND":
                break
        return meta

    if "WebP" in magic_type and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        pos = 12
        while pos + 8 <= len(data):
            cid = data[pos : pos + 4]
            csz = struct.unpack("<I", data[pos + 4 : pos + 8])[0]
            cstart = pos + 8
            cend = min(len(data), cstart + csz)
            chunk = data[cstart:cend]
            pos = cstart + csz + (csz & 1)
            if cid == b"EXIF":
                tiff = chunk[6:] if chunk.startswith(b"Exif\x00\x00") else chunk
                meta.update(_parse_tiff_exif(tiff))
            elif cid == b"XMP ":
                meta.update(_parse_xmp_xml(chunk.decode("utf-8", errors="replace")))
        return meta

    return meta


def parse_document_metadata(path: Path) -> dict[str, Any]:
    """Extract author, creator, comments, links, and XMP from PDF, OOXML, and ODF documents."""
    meta: dict[str, Any] = {}
    data = path.read_bytes()
    if data.startswith(b"%PDF-"):
        text = data[:1_000_000].decode("latin-1", errors="ignore")
        for key in ("Author", "Creator", "Producer", "Title", "Subject", "Keywords", "CreationDate", "ModDate"):
            m_lit = re.search(rf"/{key}\s*\(([^)]{{1,200}})\)", text)
            if m_lit:
                meta[f"pdf_{key.lower()}"] = m_lit.group(1)
                continue
            m_hex = re.search(rf"/{key}\s*<([0-9A-Fa-f]{{4,400}})>", text)
            if m_hex:
                try:
                    raw = bytes.fromhex(m_hex.group(1))
                    if raw.startswith(b"\xfe\xff"):
                        meta[f"pdf_{key.lower()}"] = raw[2:].decode("utf-16-be", errors="replace")
                    else:
                        meta[f"pdf_{key.lower()}"] = raw.decode("utf-8", errors="replace")
                except ValueError:
                    pass
        if "<x:xmpmeta" in text:
            meta.update(_parse_xmp_xml(text))
    elif zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = set(zf.namelist())
                for xml_name in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml", "meta.xml"):
                    if xml_name in names:
                        root = ET.fromstring(zf.read(xml_name))
                        for elem in root.iter():
                            tag = elem.tag.split("}", 1)[-1]
                            if elem.text and elem.text.strip():
                                meta[f"doc_{tag}"] = elem.text.strip()
                if "word/comments.xml" in names:
                    root = ET.fromstring(zf.read("word/comments.xml"))
                    comments = []
                    for elem in root.iter():
                        if elem.tag.endswith("}comment"):
                            author = elem.attrib.get("{http://schemas.openxmlformats.org/wordprocessingml/2006/main}author", "")
                            txt = "".join(t.text for t in elem.iter() if t.tag.endswith("}t") and t.text)
                            if txt:
                                comments.append(f"{author}: {txt}" if author else txt)
                    if comments:
                        meta["doc_comments"] = comments[:15]
                ext_links: list[str] = []
                for rel_name in names:
                    if rel_name.endswith(".rels"):
                        rel_root = ET.fromstring(zf.read(rel_name))
                        for rel in rel_root.iter():
                            target = rel.attrib.get("Target", "")
                            if target.startswith(("http://", "https://", "mailto:")) and target not in ext_links:
                                ext_links.append(target)
                if ext_links:
                    meta["doc_hyperlinks"] = ext_links[:20]
        except (zipfile.BadZipFile, ET.ParseError, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
            pass
    return meta


def parse_eml_osint(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Parse .eml email headers (From, Return-Path, Received IPs, X-headers) and body."""
    raw = path.read_bytes()
    msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw)
    findings: list[Finding] = []

    interesting_headers: dict[str, Any] = {}
    for h in ("From", "To", "Subject", "Date", "Return-Path", "Reply-To", "Message-ID", "X-Originating-IP", "Authentication-Results"):
        val = msg.get(h)
        if val:
            interesting_headers[h] = str(val)

    x_headers = {k: str(v) for k, v in msg.items() if k.lower().startswith("x-") and k not in interesting_headers}
    if x_headers:
        interesting_headers["x_headers"] = x_headers

    received = [str(r) for r in msg.get_all("Received", [])]
    rec_ips = sorted({ip for r in received for ip in _IPV4_RE.findall(r)})
    if received:
        interesting_headers["received_hops"] = len(received)
        interesting_headers["received_ips"] = rec_ips

    hdr_dump = json.dumps(interesting_headers)
    hdr_flags = matcher.find_flags(hdr_dump)
    findings.append(
        Finding(
            plugin="osint",
            title="Email (.eml) header & hop analysis",
            detail=f"{path.name}: {hdr_dump[:240]}",
            confidence="high" if hdr_flags else "info",
            flag_candidate=hdr_flags[0] if hdr_flags else None,
            artifact_path=str(path),
            data=interesting_headers,
        )
    )

    body_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    pass
    else:
        try:
            body_parts.append(str(msg.get_content()))
        except Exception:
            pass
    body_text = "\n".join(body_parts)
    if body_text.strip():
        findings.extend(extract_osint_entities(body_text, matcher, f"{path.name} body"))
    return findings


def decode_snowflake_id(raw_id: str) -> dict[str, str] | None:
    """Decode Discord/Twitter 64-bit Snowflake IDs into UTC timestamps."""
    try:
        val = int(raw_id)
    except ValueError:
        return None
    if val < (1 << 40):
        return None

    discord_ms = (val >> 22) + 1420070400000
    twitter_ms = (val >> 22) + 1288834974657
    now_ms = int(dt.datetime.now(dt.timezone.utc).timestamp() * 1000) + 86400_000 * 365 * 5
    min_ms = int(dt.datetime(2012, 1, 1, tzinfo=dt.timezone.utc).timestamp() * 1000)

    out: dict[str, str] = {}
    if min_ms <= discord_ms <= now_ms:
        out["discord_utc"] = dt.datetime.fromtimestamp(discord_ms / 1000, tz=dt.timezone.utc).isoformat()
    if min_ms <= twitter_ms <= now_ms:
        out["twitter_utc"] = dt.datetime.fromtimestamp(twitter_ms / 1000, tz=dt.timezone.utc).isoformat()
    return out if out else None


def decode_uuid_v1(uuid_str: str) -> dict[str, str] | None:
    """Decode RFC 4122 UUIDv1 timestamp and node MAC address."""
    m = _UUID_V1_RE.fullmatch(uuid_str.strip())
    if not m:
        return None
    time_low, time_mid, time_hi_ver, _, node = m.groups()
    timestamp_100ns = int(time_hi_ver[1:] + time_mid + time_low, 16)
    unix_secs = (timestamp_100ns / 1e7) - 12219292800.0
    if unix_secs < 0 or unix_secs > 4102444800:
        return None
    ts = dt.datetime.fromtimestamp(unix_secs, tz=dt.timezone.utc).isoformat()
    mac = ":".join(node[i : i + 2] for i in range(0, 12, 2))
    return {"utc": ts, "node_mac": mac}


def extract_osint_entities(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Extract OSINT pivots: emails, handles, URLs, IPs, GPS/DDM/W3W/PlusCode/MGRS, Snowflakes, UUIDv1, SSH/PGP, wallets."""
    findings: list[Finding] = []

    emails = sorted(set(_EMAIL_RE.findall(text)))[:20]
    handles = sorted(set(_HANDLE_RE.findall(text)))[:20]
    urls = sorted(set(_URL_RE.findall(text)))[:20]
    ips = sorted(set(_IPV4_RE.findall(text)))[:20]
    eth = sorted(set(_ETH_RE.findall(text)))[:8]
    btc = sorted(set(_BTC_RE.findall(text)))[:8]
    phones = sorted(set(_PHONE_RE.findall(text)))[:10]
    macs = sorted({m.lower() for m in _MAC_BSSID_RE.findall(text) if m.lower() not in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "00-00-00-00-00-00"}})[:10]
    w3w = sorted(set(_W3W_RE.findall(text)))[:8]
    plus_codes = sorted(set(_PLUS_CODE_RE.findall(text)))[:8]
    mgrs_hits = sorted(set(_MGRS_RE.findall(text)))[:8]

    if emails:
        findings.append(Finding(plugin="osint", title="Email addresses extracted", detail=f"[{source}] {', '.join(emails)}", confidence="info", data={"emails": emails}))
    if handles:
        findings.append(Finding(plugin="osint", title="Social / username handles extracted", detail=f"[{source}] {', '.join(handles)}", confidence="info", data={"handles": handles}))
    if urls:
        findings.append(Finding(plugin="osint", title="URLs extracted", detail=f"[{source}] {', '.join(urls[:6])}", confidence="info", data={"urls": urls}))
    if ips:
        findings.append(Finding(plugin="osint", title="IPv4 addresses extracted", detail=f"[{source}] {', '.join(ips)}", confidence="info", data={"ips": ips}))
    if phones:
        findings.append(Finding(plugin="osint", title="International phone numbers extracted", detail=f"[{source}] {', '.join(phones)}", confidence="info", data={"phones": phones}))
    if macs:
        findings.append(Finding(plugin="osint", title="MAC / BSSID addresses detected (WiGLE pivot)", detail=f"[{source}] {', '.join(macs)} -> https://wigle.net/", confidence="medium", data={"bssids": macs}))
    if eth or btc:
        findings.append(Finding(plugin="osint", title="Blockchain addresses detected", detail=f"[{source}] ETH={eth} BTC={btc}", confidence="info", data={"eth": eth, "btc": btc}))
    if w3w:
        findings.append(Finding(plugin="osint", title="What3Words locations detected", detail=f"[{source}] {', '.join('///' + w for w in w3w)}", confidence="medium", data={"what3words": w3w}))
    if plus_codes:
        findings.append(Finding(plugin="osint", title="Plus Codes (Open Location Code) detected", detail=f"[{source}] {', '.join(plus_codes)}", confidence="medium", data={"plus_codes": plus_codes}))
    if mgrs_hits:
        findings.append(Finding(plugin="osint", title="MGRS grid coordinates detected", detail=f"[{source}] {', '.join(mgrs_hits)}", confidence="medium", data={"mgrs": mgrs_hits}))

    seen_coords: set[tuple[float, float]] = set()
    for m in _MAP_URL_COORD_RE.finditer(text):
        lat, lon = round(float(m.group(1)), 6), round(float(m.group(2)), 6)
        if -90 <= lat <= 90 and -180 <= lon <= 180 and (lat, lon) not in seen_coords and len(seen_coords) < 10:
            seen_coords.add((lat, lon))
            findings.append(
                Finding(
                    plugin="osint",
                    title="Map URL coordinates extracted",
                    detail=f"[{source}] ({lat}, {lon}) | {_coord_links(lat, lon)}",
                    confidence="medium",
                    data={"lat": lat, "lon": lon},
                )
            )

    for m in _COORD_DEC_RE.finditer(text):
        lat, lon = float(m.group(1)), float(m.group(2))
        if -90 <= lat <= 90 and -180 <= lon <= 180 and (abs(lat) > 0.01 or abs(lon) > 0.01):
            pair = (round(lat, 6), round(lon, 6))
            if pair not in seen_coords and len(seen_coords) < 10:
                seen_coords.add(pair)
                findings.append(
                    Finding(
                        plugin="osint",
                        title="Decimal GPS coordinates detected",
                        detail=f"[{source}] {pair} | {_coord_links(*pair)}",
                        confidence="medium",
                        data={"lat": pair[0], "lon": pair[1]},
                    )
                )

    for m in _COORD_DMS_RE.finditer(text):
        lat = _dms_to_decimal([float(m.group(1)), float(m.group(2)), float(m.group(3))], m.group(4))
        lon = _dms_to_decimal([float(m.group(5)), float(m.group(6)), float(m.group(7))], m.group(8))
        if lat is not None and lon is not None and (lat, lon) not in seen_coords:
            seen_coords.add((lat, lon))
            findings.append(
                Finding(
                    plugin="osint",
                    title="DMS GPS coordinates converted",
                    detail=f"[{source}] ({lat}, {lon}) | {_coord_links(lat, lon)}",
                    confidence="medium",
                    data={"lat": lat, "lon": lon},
                )
            )

    for m in _COORD_DDM_RE.finditer(text):
        ns, lat_d, lat_m, ew, lon_d, lon_m = m.groups()
        lat = round((float(lat_d) + float(lat_m) / 60.0) * (-1 if ns.upper() == "S" else 1), 6)
        lon = round((float(lon_d) + float(lon_m) / 60.0) * (-1 if ew.upper() == "W" else 1), 6)
        if -90 <= lat <= 90 and -180 <= lon <= 180 and (lat, lon) not in seen_coords:
            seen_coords.add((lat, lon))
            findings.append(
                Finding(
                    plugin="osint",
                    title="DDM GPS coordinates converted",
                    detail=f"[{source}] ({lat}, {lon}) | {_coord_links(lat, lon)}",
                    confidence="medium",
                    data={"lat": lat, "lon": lon},
                )
            )

    seen_snowflakes: set[str] = set()
    for m in _SNOWFLAKE_RE.finditer(text):
        sid = m.group(1)
        if sid in seen_snowflakes or len(seen_snowflakes) >= 10:
            continue
        decoded = decode_snowflake_id(sid)
        if decoded:
            seen_snowflakes.add(sid)
            findings.append(
                Finding(
                    plugin="osint",
                    title=f"Snowflake ID decoded ({sid})",
                    detail=f"[{source}] {json.dumps(decoded)}",
                    confidence="medium",
                    data=decoded,
                )
            )

    seen_uuids: set[str] = set()
    for m in _UUID_V1_RE.finditer(text):
        uid = m.group(0).lower()
        if uid in seen_uuids or len(seen_uuids) >= 10:
            continue
        decoded = decode_uuid_v1(uid)
        if decoded:
            seen_uuids.add(uid)
            findings.append(
                Finding(
                    plugin="osint",
                    title=f"UUIDv1 timestamp/MAC decoded ({uid})",
                    detail=f"[{source}] utc={decoded['utc']}, node_mac={decoded['node_mac']}",
                    confidence="medium",
                    data=decoded,
                )
            )

    for m in _SSH_PUB_RE.finditer(text):
        ktype, comment = m.group(1), m.group(2) or "(no comment)"
        findings.append(
            Finding(
                plugin="osint",
                title="SSH public key detected",
                detail=f"[{source}] type={ktype}, comment={comment}",
                confidence="medium",
                data={"key_type": ktype, "comment": comment},
            )
        )

    if "-----BEGIN PGP PUBLIC KEY BLOCK-----" in text:
        findings.append(
            Finding(
                plugin="osint",
                title="PGP public key block detected",
                detail=f"[{source}] Contains PGP public key (inspect UID/emails via `gpg --show-keys`)",
                confidence="medium",
            )
        )

    for flag in matcher.find_flags(text):
        findings.append(
            Finding(
                plugin="osint",
                title="Flag match in OSINT text",
                detail=f"[{source}] `{flag}`",
                confidence="high",
                flag_candidate=flag,
            )
        )

    return findings


def _check_base64_in_metadata(meta: dict[str, Any], matcher: FlagMatcher, source: str) -> list[Finding]:
    """Check EXIF/doc string fields for Base64-encoded flags or clues."""
    findings: list[Finding] = []
    for k, v in meta.items():
        if not isinstance(v, str) or len(v) < 8:
            continue
        compact = v.strip()
        if re.fullmatch(r"[A-Za-z0-9+/=]{8,256}", compact):
            padded = compact + "=" * ((4 - len(compact) % 4) % 4)
            try:
                dec = base64.b64decode(padded).decode("utf-8", errors="strict")
                if sum(1 for c in dec if 32 <= ord(c) <= 126) / max(1, len(dec)) >= 0.85:
                    flags = matcher.find_flags(dec)
                    findings.append(
                        Finding(
                            plugin="osint",
                            title=f"Base64 decoded in metadata ({k})",
                            detail=f"[{source}] {dec[:180]}",
                            confidence="high" if flags else "medium",
                            flag_candidate=flags[0] if flags else None,
                        )
                    )
            except (binascii.Error, UnicodeDecodeError, ValueError):
                pass
    return findings


def inspect_git_repo(repo_dir: Path, matcher: FlagMatcher) -> list[Finding]:
    """Read-only inspection of a local .git repository's config and commit history."""
    git_dir = repo_dir / ".git" if (repo_dir / ".git").is_dir() else repo_dir
    if not (git_dir / "HEAD").is_file():
        return []
    findings: list[Finding] = []
    cfg = git_dir / "config"
    if cfg.is_file():
        cfg_txt = cfg.read_text(encoding="utf-8", errors="ignore")
        for flag in matcher.find_flags(cfg_txt):
            findings.append(
                Finding(
                    plugin="osint",
                    title="Flag found in .git/config",
                    detail=f"`{flag}`",
                    confidence="high",
                    flag_candidate=flag,
                    artifact_path=str(cfg),
                )
            )
    try:
        proc = subprocess.run(
            ["git", "--git-dir", str(git_dir), "log", "--all", "-n", "30", "--format=%h|%an|%ae|%s"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            lines = proc.stdout.strip().splitlines()
            for line in lines:
                for flag in matcher.find_flags(line):
                    findings.append(
                        Finding(
                            plugin="osint",
                            title="Flag found in Git commit metadata",
                            detail=line[:180],
                            confidence="high",
                            flag_candidate=flag,
                        )
                    )
            findings.append(
                Finding(
                    plugin="osint",
                    title="Git commit history inspected",
                    detail=f"Found {len(lines)} commits; latest: {lines[0][:140]}",
                    confidence="info",
                    data={"commits": lines[:15]},
                )
            )
    except (OSError, subprocess.SubprocessError):
        pass
    return findings


def _fetch_json(url: str, timeout: int = 10) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ctf-tool/0.2 (https://github.com/ninadgowdru/CTF-Tool)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def passive_network_osint(
    domain: str | None,
    handle: str | None,
    matcher: FlagMatcher,
) -> tuple[list[Finding], list[str]]:
    """Run passive public API lookups (DoH DNS/DMARC, RDAP, crt.sh, Wayback CDX, GitHub profile & public events)."""
    findings: list[Finding] = []
    notes: list[str] = []

    if domain:
        for query_name, rtypes in ((domain, ("TXT", "A", "AAAA", "MX", "NS", "CNAME")), (f"_dmarc.{domain}", ("TXT",))):
            for rtype in rtypes:
                try:
                    res = _fetch_json(f"https://dns.google/resolve?name={urllib.parse.quote(query_name)}&type={rtype}")
                    answers = [a.get("data", "") for a in res.get("Answer", [])]
                    if answers:
                        joined = " | ".join(str(a) for a in answers[:8])
                        flags = matcher.find_flags(joined)
                        findings.append(
                            Finding(
                                plugin="osint",
                                title=f"DNS {rtype} records for {query_name}",
                                detail=joined[:220],
                                confidence="high" if flags else "info",
                                flag_candidate=flags[0] if flags else None,
                                data={"rtype": rtype, "answers": answers},
                            )
                        )
                except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
                    notes.append(f"DNS {rtype} ({query_name}) lookup failed: {exc}")

        try:
            rdap = _fetch_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}")
            if isinstance(rdap, dict):
                events = {ev.get("eventAction"): ev.get("eventDate") for ev in rdap.get("events", []) if isinstance(ev, dict)}
                findings.append(
                    Finding(
                        plugin="osint",
                        title=f"RDAP registration info ({domain})",
                        detail=f"status={rdap.get('status', [])}, events={json.dumps(events)[:180]}",
                        confidence="info",
                        data={"rdap_events": events},
                    )
                )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            notes.append(f"RDAP lookup failed: {exc}")

        try:
            certs = _fetch_json(f"https://crt.sh/?q={urllib.parse.quote(domain)}&output=json")
            if isinstance(certs, list):
                names = sorted(
                    {n.strip() for c in certs[:50] for n in str(c.get("name_value", "")).splitlines() if n.strip()}
                )
                if names:
                    findings.append(
                        Finding(
                            plugin="osint",
                            title=f"Certificate Transparency SANs ({domain})",
                            detail=f"{len(names)} unique names: {', '.join(names[:10])}",
                            confidence="info",
                            data={"san_names": names[:40]},
                        )
                    )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            notes.append(f"crt.sh lookup failed: {exc}")

        try:
            cdx = _fetch_json(
                f"https://web.archive.org/cdx/search/cdx?url={urllib.parse.quote(domain)}/*&output=json&limit=10&collapse=urlkey"
            )
            if isinstance(cdx, list) and len(cdx) > 1:
                urls = [row[2] for row in cdx[1:] if len(row) >= 3]
                findings.append(
                    Finding(
                        plugin="osint",
                        title=f"Wayback Machine archived URLs ({domain})",
                        detail=", ".join(urls[:6]),
                        confidence="info",
                        data={"archived_urls": urls},
                    )
                )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            notes.append(f"Wayback CDX lookup failed: {exc}")

    if handle:
        clean = handle.lstrip("@")
        try:
            profile = _fetch_json(f"https://api.github.com/users/{urllib.parse.quote(clean)}")
            if isinstance(profile, dict) and profile.get("login"):
                summary = (
                    f"login={profile.get('login')}, name={profile.get('name')}, "
                    f"bio={profile.get('bio')}, blog={profile.get('blog')}, "
                    f"public_repos={profile.get('public_repos')}"
                )
                flags = matcher.find_flags(summary)
                findings.append(
                    Finding(
                        plugin="osint",
                        title=f"GitHub profile found for @{clean}",
                        detail=summary[:240],
                        confidence="high" if flags else "medium",
                        flag_candidate=flags[0] if flags else None,
                        data={"github_profile": profile},
                    )
                )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            notes.append(f"GitHub user lookup failed: {exc}")

        try:
            events = _fetch_json(f"https://api.github.com/users/{urllib.parse.quote(clean)}/events/public")
            if isinstance(events, list):
                emails_found: set[str] = set()
                commit_msgs: list[str] = []
                for ev in events[:20]:
                    payload = ev.get("payload", {}) if isinstance(ev, dict) else {}
                    for commit in payload.get("commits", []):
                        author = commit.get("author", {})
                        if author.get("email"):
                            emails_found.add(f"{author.get('name', '')} <{author['email']}>")
                        if commit.get("message"):
                            commit_msgs.append(commit["message"].splitlines()[0][:100])
                if emails_found or commit_msgs:
                    joined = "; ".join(sorted(emails_found)[:5] + commit_msgs[:5])
                    flags = matcher.find_flags(joined)
                    findings.append(
                        Finding(
                            plugin="osint",
                            title=f"GitHub public push-event metadata (@{clean})",
                            detail=joined[:240],
                            confidence="high" if flags else "medium",
                            flag_candidate=flags[0] if flags else None,
                            data={"emails": sorted(emails_found), "commits": commit_msgs[:10]},
                        )
                    )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            notes.append(f"GitHub public events lookup failed: {exc}")

    return findings, notes


def passive_geo_to_ip_osint(
    lat: float,
    lon: float,
    matcher: FlagMatcher,
) -> tuple[list[Finding], list[str]]:
    """Reverse-geocode (lat, lon) via Nominatim, find nearby venue/webcam websites via Overpass, and resolve their IPs."""
    findings: list[Finding] = []
    notes: list[str] = []
    city_name = ""
    country_code = ""

    # 1. OpenStreetMap Nominatim Reverse Geocode
    try:
        nom = _fetch_json(
            f"https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat={lat}&lon={lon}&zoom=18&addressdetails=1"
        )
        if isinstance(nom, dict) and nom.get("display_name"):
            addr = nom.get("address", {}) if isinstance(nom.get("address"), dict) else {}
            city_name = str(addr.get("city") or addr.get("town") or addr.get("village") or addr.get("county") or "")
            country_code = str(addr.get("country_code") or "").upper()
            shodan_q = f'city:"{city_name}" country:"{country_code}" webcam' if city_name and country_code else ""
            findings.append(
                Finding(
                    plugin="osint",
                    title=f"Reverse geocode ({lat}, {lon})",
                    detail=f"{nom['display_name']}" + (f" | Shodan query: {shodan_q}" if shodan_q else ""),
                    confidence="high",
                    data={"address": addr, "display_name": nom["display_name"], "shodan_query": shodan_q},
                )
            )
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        notes.append(f"Nominatim reverse geocode failed: {exc}")

    # 2. Overpass API nearby POIs with websites / surveillance tags -> resolve domain to IP
    overpass_q = (
        f"[out:json][timeout:10];("
        f'node(around:150,{lat},{lon})["website"];'
        f'way(around:150,{lat},{lon})["website"];'
        f'node(around:150,{lat},{lon})["contact:website"];'
        f'node(around:150,{lat},{lon})["man_made"="surveillance"];'
        f");out center 15;"
    )
    try:
        url = "https://overpass-api.de/api/interpreter?data=" + urllib.parse.quote(overpass_q)
        ov = _fetch_json(url, timeout=15)
        domains_seen: list[str] = []
        poi_summaries: list[str] = []
        for elem in ov.get("elements", [])[:15]:
            tags = elem.get("tags", {}) if isinstance(elem, dict) else {}
            name = tags.get("name", tags.get("operator", "POI"))
            site = tags.get("website") or tags.get("contact:website")
            if site:
                host = urllib.parse.urlparse(site if "://" in site else f"https://{site}").hostname
                if host and host not in domains_seen:
                    domains_seen.append(host)
                    poi_summaries.append(f"{name} ({host})")
            elif tags.get("man_made") == "surveillance":
                poi_summaries.append(f"Surveillance node: {name}")

        if poi_summaries:
            findings.append(
                Finding(
                    plugin="osint",
                    title=f"Nearby OSM venues/surveillance near ({lat}, {lon})",
                    detail=", ".join(poi_summaries[:8]),
                    confidence="medium",
                    data={"nearby_domains": domains_seen, "pois": poi_summaries},
                )
            )

        for dom in domains_seen[:4]:
            for rtype in ("A", "AAAA"):
                try:
                    res = _fetch_json(f"https://dns.google/resolve?name={urllib.parse.quote(dom)}&type={rtype}")
                    ips = [str(a.get("data", "")) for a in res.get("Answer", []) if a.get("data")]
                    if ips:
                        findings.append(
                            Finding(
                                plugin="osint",
                                title=f"Location-linked domain IP ({dom} {rtype})",
                                detail=f"{dom} -> {', '.join(ips[:5])}",
                                confidence="medium",
                                data={"domain": dom, "rtype": rtype, "ips": ips},
                            )
                        )
                except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
                    pass
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
        notes.append(f"Overpass nearby POI lookup failed: {exc}")

    return findings, notes


class OsintPlugin(BasePlugin):
    """Comprehensive OSINT analyzer across images, docs, emails, geo formats, Snowflakes/UUIDv1, Git, and passive DNS/RDAP/CT/Wayback."""

    name = "osint"
    category = "osint"
    description = "EXIF/GPS/XMP (JPEG/PNG/WebP/TIFF), PDF/Office/EML metadata, DDM/W3W/PlusCode/MGRS, Snowflakes/UUIDv1, Git, passive DNS/RDAP/CT"
    priority = 25

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return bool(
            ctx.text
            or ctx.url
            or ctx.artifacts
            or ctx.extra.get("osint_domain")
            or ctx.extra.get("osint_handle")
            or ctx.extra.get("git_dirs")
        )

    def run(self, ctx: ChallengeContext) -> PluginResult:
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []
        notes: list[str] = []

        if ctx.text:
            findings.extend(extract_osint_entities(ctx.text, matcher, "inline text"))

        checked_git_roots: set[Path] = set()
        for gdir in ctx.extra.get("git_dirs", []):
            p = Path(gdir)
            if p not in checked_git_roots:
                checked_git_roots.add(p)
                findings.extend(inspect_git_repo(p, matcher))

        for artifact in ctx.artifacts:
            parent = artifact.path.parent
            if (parent / ".git").is_dir() and parent not in checked_git_roots:
                checked_git_roots.add(parent)
                findings.extend(inspect_git_repo(parent, matcher))

            if any(fmt in artifact.magic_type for fmt in ("JPEG", "PNG", "WebP", "TIFF")):
                raw = artifact.path.read_bytes()
                img_meta = parse_image_osint_metadata(raw, artifact.magic_type)
                if img_meta:
                    meta_str = json.dumps(img_meta)
                    flags = matcher.find_flags(meta_str)
                    if "decimal_gps" in img_meta:
                        lat, lon = img_meta["decimal_gps"]
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title="EXIF GPS coordinates recovered",
                                detail=f"{artifact.path.name}: ({lat}, {lon}) | {_coord_links(lat, lon)}",
                                confidence="high",
                                artifact_path=str(artifact.path),
                                data=img_meta,
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title="Image EXIF/XMP metadata extracted",
                                detail=f"{artifact.path.name}: {meta_str[:220]}",
                                confidence="high" if flags else "info",
                                flag_candidate=flags[0] if flags else None,
                                artifact_path=str(artifact.path),
                                data=img_meta,
                            )
                        )
                    if "exif_thumbnail" in img_meta:
                        thumb = img_meta["exif_thumbnail"]
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title="Embedded EXIF IFD1 thumbnail detected",
                                detail=f"{artifact.path.name} contains {thumb['length']}-byte EXIF thumbnail (check for uncropped original)",
                                confidence="medium",
                                artifact_path=str(artifact.path),
                                data=thumb,
                            )
                        )
                        # Inspect embedded thumbnail payload for flags/nested metadata
                        t_off = int(thumb["offset"])
                        t_len = int(thumb["length"])
                        exif_idx = raw.find(b"Exif\x00\x00")
                        if exif_idx != -1:
                            t_base = exif_idx + 6
                            t_blob = raw[t_base + t_off : t_base + t_off + t_len]
                            for t_flag in matcher.find_flags_bytes(t_blob):
                                findings.append(
                                    Finding(
                                        plugin=self.name,
                                        title="Flag found in EXIF thumbnail bytes",
                                        detail=f"{artifact.path.name}: `{t_flag}`",
                                        confidence="high",
                                        flag_candidate=t_flag,
                                        artifact_path=str(artifact.path),
                                    )
                                )
                    findings.extend(_check_base64_in_metadata(img_meta, matcher, artifact.path.name))

            elif "PDF" in artifact.magic_type or artifact.path.suffix.lower() in {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}:
                doc_meta = parse_document_metadata(artifact.path)
                if doc_meta:
                    meta_str = json.dumps(doc_meta)
                    flags = matcher.find_flags(meta_str)
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="Document metadata/comments/links extracted",
                            detail=f"{artifact.path.name}: {meta_str[:220]}",
                            confidence="high" if flags else "info",
                            flag_candidate=flags[0] if flags else None,
                            artifact_path=str(artifact.path),
                            data=doc_meta,
                        )
                    )
                    findings.extend(_check_base64_in_metadata(doc_meta, matcher, artifact.path.name))

            elif "Email" in artifact.magic_type or artifact.path.suffix.lower() == ".eml":
                findings.extend(parse_eml_osint(artifact.path, matcher))
                continue

            if artifact.size <= 512 * 1024 and (
                "text" in artifact.magic_type.lower()
                or artifact.path.suffix.lower() in {".txt", ".md", ".html", ".json", ".csv", ".log"}
            ):
                txt = artifact.path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(extract_osint_entities(txt, matcher, artifact.path.name))

        domain = ctx.extra.get("osint_domain")
        if not domain and ctx.url:
            domain = urllib.parse.urlparse(ctx.url).hostname
        handle = ctx.extra.get("osint_handle")

        if handle:
            clean = handle.lstrip("@")
            findings.append(
                Finding(
                    plugin=self.name,
                    title=f"Username pivot links for @{clean}",
                    detail=(
                        f"https://github.com/{clean} | https://gitlab.com/{clean} | "
                        f"https://www.reddit.com/user/{clean} | https://keybase.io/{clean}"
                    ),
                    confidence="info",
                )
            )

        if domain or handle:
            if not ctx.allow_network:
                notes.append("OSINT domain/handle provided; pass --allow-network for passive DNS/RDAP/crt.sh/Wayback/GitHub lookups")
            else:
                net_findings, net_notes = passive_network_osint(domain, handle, matcher)
                findings.extend(net_findings)
                notes.extend(net_notes)

        # Collect recovered coordinates for location-to-IP / Shodan / SunCalc pivots
        geo_pairs: list[tuple[float, float]] = []
        for f in findings:
            if "decimal_gps" in f.data and isinstance(f.data["decimal_gps"], tuple):
                pair = f.data["decimal_gps"]
                if pair not in geo_pairs:
                    geo_pairs.append(pair)
            elif "lat" in f.data and "lon" in f.data:
                pair = (float(f.data["lat"]), float(f.data["lon"]))
                if pair not in geo_pairs:
                    geo_pairs.append(pair)

        if geo_pairs:
            lat0, lon0 = geo_pairs[0]
            findings.append(
                Finding(
                    plugin=self.name,
                    title="Geolocation-to-Infrastructure OSINT pivots",
                    detail=(
                        f"Coords ({lat0}, {lon0}) | SunCalc: https://www.suncalc.org/#/{lat0},{lon0},16/ | "
                        f"Overpass: https://overpass-turbo.eu/ | Shodan/Censys: filter by reverse-geocoded city/country + port:80,554,8080"
                    ),
                    confidence="info",
                    data={"lat": lat0, "lon": lon0},
                )
            )
            if ctx.allow_network:
                g_findings, g_notes = passive_geo_to_ip_osint(lat0, lon0, matcher)
                findings.extend(g_findings)
                notes.extend(g_notes)
            else:
                notes.append("GPS coordinates detected; pass --allow-network for Nominatim reverse-geocode + Overpass nearby domain/IP resolution")

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
            notes=notes,
        )
