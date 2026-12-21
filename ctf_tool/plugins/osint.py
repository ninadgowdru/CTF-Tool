"""OSINT plugin: EXIF/GPS/XMP, PDF/Office metadata, Snowflake/UUIDv1, Git history, and passive DNS/CT/Wayback."""

from __future__ import annotations

import datetime as dt
import json
import re
import struct
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+")
_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_HANDLE_RE = re.compile(r"(?<![A-Za-z0-9._%+-])@[A-Za-z0-9_]{3,32}\b")
_COORD_DEC_RE = re.compile(r"(?<![0-9.-])(-?(?:[1-8]?\d(?:\.\d{3,})|90\.0+))\s*,\s*(-?(?:1[0-7]\d(?:\.\d{3,})|[1-9]?\d(?:\.\d{3,})|180\.0+))(?![0-9.])")
_COORD_DMS_RE = re.compile(r"""(\d{1,3})°\s*(\d{1,2})['′]\s*(\d{1,2}(?:\.\d+)?)["″]?\s*([NS])[,\s]+(\d{1,3})°\s*(\d{1,2})['′]\s*(\d{1,2}(?:\.\d+)?)["″]?\s*([EW])""")
_SNOWFLAKE_RE = re.compile(r"(?<![0-9a-fA-FxX])\b(\d{17,19})\b(?![0-9a-fA-F])")
_UUID_V1_RE = re.compile(r"\b([0-9a-fA-F]{8})-([0-9a-fA-F]{4})-(1[0-9a-fA-F]{3})-([89abAB][0-9a-fA-F]{3})-([0-9a-fA-F]{12})\b")
_ETH_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_BTC_RE = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")

_IFD0_TAGS = {
    0x010E: "ImageDescription",
    0x010F: "Make",
    0x0110: "Model",
    0x0131: "Software",
    0x0132: "DateTime",
    0x013B: "Artist",
    0x8298: "Copyright",
}

_EXIF_TAGS = {
    0x9003: "DateTimeOriginal",
    0x9004: "DateTimeDigitized",
    0x9286: "UserComment",
    0xA431: "BodySerialNumber",
    0xA434: "LensModel",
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

    if ftype == 2:  # ASCII
        return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
    if ftype == 1 or ftype == 7:
        if raw.startswith(b"ASCII\x00\x00\x00"):
            return raw[8:].decode("ascii", errors="replace").strip("\x00 ")
        return raw.decode("utf-8", errors="replace").strip("\x00 ")
    if ftype == 3:
        vals = struct.unpack(f"{endian}{count}H", raw)
        return vals[0] if count == 1 else list(vals)
    if ftype == 4:
        vals = struct.unpack(f"{endian}{count}I", raw)
        return vals[0] if count == 1 else list(vals)
    if ftype == 5:  # RATIONAL
        rats = []
        for i in range(count):
            num, den = struct.unpack(f"{endian}II", raw[i * 8 : (i + 1) * 8])
            rats.append(num / den if den else 0.0)
        return rats[0] if count == 1 else rats
    return None


def _parse_ifd(
    tiff: bytes, endian: str, offset: int, tag_map: dict[int, str]
) -> tuple[dict[str, Any], dict[int, int]]:
    out: dict[str, Any] = {}
    sub_ptrs: dict[int, int] = {}
    if offset <= 0 or offset + 2 > len(tiff):
        return out, sub_ptrs
    count = struct.unpack(f"{endian}H", tiff[offset : offset + 2])[0]
    pos = offset + 2
    for _ in range(min(count, 256)):
        if pos + 12 > len(tiff):
            break
        tag, ftype, val_count = struct.unpack(f"{endian}HHI", tiff[pos : pos + 8])
        val_bytes = tiff[pos + 8 : pos + 12]
        pos += 12
        if tag in (0x8769, 0x8825):
            sub_ptrs[tag] = struct.unpack(f"{endian}I", val_bytes)[0]
            continue
        if tag in tag_map:
            val = _read_tiff_value(tiff, endian, ftype, val_count, val_bytes)
            if val not in (None, ""):
                out[tag_map[tag]] = val
    return out, sub_ptrs


def _dms_to_decimal(dms: list[float], ref: str) -> float | None:
    if len(dms) != 3:
        return None
    dec = dms[0] + dms[1] / 60.0 + dms[2] / 3600.0
    if ref.upper() in ("S", "W"):
        dec = -dec
    return round(dec, 6)


def parse_jpeg_osint_metadata(data: bytes) -> dict[str, Any]:
    """Parse JPEG EXIF IFDs, GPS coordinates, XMP XML, and COM comments."""
    meta: dict[str, Any] = {}
    if not data.startswith(b"\xff\xd8"):
        return meta

    pos = 2
    comments: list[str] = []
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker in (0xD9, 0xDA):  # EOI or SOS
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

        if marker == 0xFE:  # COM
            txt = seg.decode("utf-8", errors="replace").strip()
            if txt:
                comments.append(txt)
        elif marker == 0xE1 and seg.startswith(b"Exif\x00\x00"):
            tiff = seg[6:]
            if len(tiff) >= 8:
                endian = "<" if tiff[:2] == b"II" else (">" if tiff[:2] == b"MM" else "")
                if endian:
                    ifd0_off = struct.unpack(f"{endian}I", tiff[4:8])[0]
                    ifd0, ptrs = _parse_ifd(tiff, endian, ifd0_off, _IFD0_TAGS)
                    meta.update(ifd0)
                    if 0x8769 in ptrs:
                        exif_data, _ = _parse_ifd(tiff, endian, ptrs[0x8769], _EXIF_TAGS)
                        meta.update(exif_data)
                    if 0x8825 in ptrs:
                        gps_data, _ = _parse_ifd(tiff, endian, ptrs[0x8825], _GPS_TAGS)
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
        elif marker == 0xE1 and b"<x:xmpmeta" in seg:
            xmp_str = seg.decode("utf-8", errors="replace")
            meta["xmp_excerpt"] = re.sub(r"\s+", " ", xmp_str)[:500]

    if comments:
        meta["jpeg_comments"] = comments
    return meta


def parse_document_metadata(path: Path) -> dict[str, Any]:
    """Extract author/creator/date metadata from PDF or Office OpenXML (.docx/.xlsx/.pptx) files."""
    meta: dict[str, Any] = {}
    data = path.read_bytes()
    if data.startswith(b"%PDF-"):
        text = data[:512_000].decode("latin-1", errors="ignore")
        for key in ("Author", "Creator", "Producer", "Title", "Subject", "Keywords", "CreationDate", "ModDate"):
            m = re.search(rf"/{key}\s*\(([^)]{{1,200}})\)", text)
            if m:
                meta[f"pdf_{key.lower()}"] = m.group(1)
    elif zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                names = set(zf.namelist())
                for xml_name in ("docProps/core.xml", "docProps/app.xml"):
                    if xml_name in names:
                        root = ET.fromstring(zf.read(xml_name))
                        for elem in root.iter():
                            tag = elem.tag.split("}", 1)[-1]
                            if elem.text and elem.text.strip():
                                meta[f"office_{tag}"] = elem.text.strip()
        except (zipfile.BadZipFile, ET.ParseError):
            pass
    return meta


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
    # UUID epoch is 1582-10-15; Unix epoch is 1970-01-01 (12219292800 seconds apart)
    unix_secs = (timestamp_100ns / 1e7) - 12219292800.0
    if unix_secs < 0 or unix_secs > 4102444800:
        return None
    ts = dt.datetime.fromtimestamp(unix_secs, tz=dt.timezone.utc).isoformat()
    mac = ":".join(node[i : i + 2] for i in range(0, 12, 2))
    return {"utc": ts, "node_mac": mac}


def extract_osint_entities(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Extract OSINT pivots: emails, handles, URLs, IPs, GPS coords, Snowflakes, UUIDv1, crypto wallets."""
    findings: list[Finding] = []

    emails = sorted(set(_EMAIL_RE.findall(text)))[:15]
    handles = sorted(set(_HANDLE_RE.findall(text)))[:15]
    urls = sorted(set(_URL_RE.findall(text)))[:15]
    ips = sorted(set(_IPV4_RE.findall(text)))[:15]
    eth = sorted(set(_ETH_RE.findall(text)))[:5]
    btc = sorted(set(_BTC_RE.findall(text)))[:5]

    if emails:
        findings.append(
            Finding(
                plugin="osint",
                title="Email addresses extracted",
                detail=f"[{source}] {', '.join(emails)}",
                confidence="info",
                data={"emails": emails},
            )
        )
    if handles:
        findings.append(
            Finding(
                plugin="osint",
                title="Social / username handles extracted",
                detail=f"[{source}] {', '.join(handles)}",
                confidence="info",
                data={"handles": handles},
            )
        )
    if urls:
        findings.append(
            Finding(
                plugin="osint",
                title="URLs extracted",
                detail=f"[{source}] {', '.join(urls[:6])}",
                confidence="info",
                data={"urls": urls},
            )
        )
    if ips:
        findings.append(
            Finding(
                plugin="osint",
                title="IPv4 addresses extracted",
                detail=f"[{source}] {', '.join(ips)}",
                confidence="info",
                data={"ips": ips},
            )
        )
    if eth or btc:
        findings.append(
            Finding(
                plugin="osint",
                title="Blockchain addresses detected",
                detail=f"[{source}] ETH={eth} BTC={btc}",
                confidence="info",
                data={"eth": eth, "btc": btc},
            )
        )

    for m in _COORD_DEC_RE.finditer(text):
        lat, lon = float(m.group(1)), float(m.group(2))
        if -90 <= lat <= 90 and -180 <= lon <= 180 and (abs(lat) > 0.01 or abs(lon) > 0.01):
            findings.append(
                Finding(
                    plugin="osint",
                    title="Decimal GPS coordinates detected",
                    detail=(
                        f"[{source}] ({lat}, {lon}) | "
                        f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"
                    ),
                    confidence="medium",
                    data={"lat": lat, "lon": lon},
                )
            )
            break

    for m in _COORD_DMS_RE.finditer(text):
        lat = _dms_to_decimal([float(m.group(1)), float(m.group(2)), float(m.group(3))], m.group(4))
        lon = _dms_to_decimal([float(m.group(5)), float(m.group(6)), float(m.group(7))], m.group(8))
        if lat is not None and lon is not None:
            findings.append(
                Finding(
                    plugin="osint",
                    title="DMS GPS coordinates converted",
                    detail=(
                        f"[{source}] ({lat}, {lon}) | "
                        f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"
                    ),
                    confidence="medium",
                    data={"lat": lat, "lon": lon},
                )
            )
            break

    for m in _SNOWFLAKE_RE.finditer(text):
        decoded = decode_snowflake_id(m.group(1))
        if decoded:
            findings.append(
                Finding(
                    plugin="osint",
                    title=f"Snowflake ID decoded ({m.group(1)})",
                    detail=f"[{source}] {json.dumps(decoded)}",
                    confidence="medium",
                    data=decoded,
                )
            )
            break

    for m in _UUID_V1_RE.finditer(text):
        decoded = decode_uuid_v1(m.group(0))
        if decoded:
            findings.append(
                Finding(
                    plugin="osint",
                    title=f"UUIDv1 timestamp/MAC decoded ({m.group(0)})",
                    detail=f"[{source}] utc={decoded['utc']}, node_mac={decoded['node_mac']}",
                    confidence="medium",
                    data=decoded,
                )
            )
            break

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


def _fetch_json(url: str) -> Any:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "ctf-tool/0.2 (https://github.com/ninadgowdru/CTF-Tool)",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=7) as resp:  # noqa: S310
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def passive_network_osint(
    domain: str | None,
    handle: str | None,
    matcher: FlagMatcher,
) -> tuple[list[Finding], list[str]]:
    """Run passive public API lookups (DoH DNS, crt.sh CT logs, Wayback CDX, RDAP, GitHub user)."""
    findings: list[Finding] = []
    notes: list[str] = []

    if domain:
        # 1. Google DoH DNS records (TXT, A, MX, NS)
        for rtype in ("TXT", "A", "MX", "NS"):
            try:
                res = _fetch_json(f"https://dns.google/resolve?name={urllib.parse.quote(domain)}&type={rtype}")
                answers = [a.get("data", "") for a in res.get("Answer", [])]
                if answers:
                    joined = " | ".join(str(a) for a in answers[:8])
                    flags = matcher.find_flags(joined)
                    findings.append(
                        Finding(
                            plugin="osint",
                            title=f"DNS {rtype} records for {domain}",
                            detail=joined[:220],
                            confidence="high" if flags else "info",
                            flag_candidate=flags[0] if flags else None,
                            data={"rtype": rtype, "answers": answers},
                        )
                    )
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
                notes.append(f"DNS {rtype} lookup failed: {exc}")

        # 2. Certificate Transparency (crt.sh)
        try:
            certs = _fetch_json(f"https://crt.sh/?q={urllib.parse.quote(domain)}&output=json")
            if isinstance(certs, list):
                names = sorted(
                    {
                        n.strip()
                        for c in certs[:50]
                        for n in str(c.get("name_value", "")).splitlines()
                        if n.strip()
                    }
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

        # 3. Wayback Machine CDX snapshots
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

    return findings, notes


class OsintPlugin(BasePlugin):
    """Comprehensive OSINT analyzer: EXIF/GPS/XMP, doc metadata, Snowflakes/UUIDv1, Git, and passive DNS/CT/Wayback."""

    name = "osint"
    category = "osint"
    description = "JPEG EXIF/GPS/XMP, PDF/Office metadata, Snowflake/UUIDv1, Git history, and passive DNS/CT/Wayback"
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

            if "JPEG" in artifact.magic_type:
                raw = artifact.path.read_bytes()
                exif = parse_jpeg_osint_metadata(raw)
                if exif:
                    exif_str = json.dumps(exif)
                    flags = matcher.find_flags(exif_str)
                    if "decimal_gps" in exif:
                        lat, lon = exif["decimal_gps"]
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title="EXIF GPS coordinates recovered",
                                detail=(
                                    f"{artifact.path.name}: ({lat}, {lon}) | "
                                    f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"
                                ),
                                confidence="high",
                                artifact_path=str(artifact.path),
                                data=exif,
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title="JPEG EXIF/XMP metadata extracted",
                                detail=f"{artifact.path.name}: {exif_str[:220]}",
                                confidence="high" if flags else "info",
                                flag_candidate=flags[0] if flags else None,
                                artifact_path=str(artifact.path),
                                data=exif,
                            )
                        )

            elif "PDF" in artifact.magic_type or artifact.path.suffix.lower() in {".docx", ".xlsx", ".pptx"}:
                doc_meta = parse_document_metadata(artifact.path)
                if doc_meta:
                    meta_str = json.dumps(doc_meta)
                    flags = matcher.find_flags(meta_str)
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="Document author/creator metadata extracted",
                            detail=f"{artifact.path.name}: {meta_str[:220]}",
                            confidence="high" if flags else "info",
                            flag_candidate=flags[0] if flags else None,
                            artifact_path=str(artifact.path),
                            data=doc_meta,
                        )
                    )

            if artifact.size <= 512 * 1024 and (
                "text" in artifact.magic_type.lower()
                or artifact.path.suffix.lower() in {".txt", ".md", ".html", ".json", ".csv", ".log", ".eml"}
            ):
                txt = artifact.path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(extract_osint_entities(txt, matcher, artifact.path.name))

        domain = ctx.extra.get("osint_domain")
        if not domain and ctx.url:
            domain = urllib.parse.urlparse(ctx.url).hostname
        handle = ctx.extra.get("osint_handle")

        if domain or handle:
            if not ctx.allow_network:
                notes.append("OSINT domain/handle provided; pass --allow-network for passive DNS/crt.sh/Wayback/GitHub lookups")
            else:
                net_findings, net_notes = passive_network_osint(domain, handle, matcher)
                findings.extend(net_findings)
                notes.extend(net_notes)

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
            notes=notes,
        )
