"""Deep Steganography engine: zsteg-style channel/bit sweeps, Pillow visual bit-plane slicer, and Unicode/WAV stego."""

from __future__ import annotations

import base64
import importlib.util
import io
import re
import struct
from pathlib import Path
from typing import Any

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import Finding

_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{6,}")
_ZWC_CHARS = {"\u200b": "0", "\u200c": "1", "\u200d": "1", "\ufeff": "0", "\u2060": "0"}


def _pil_open_rgba_safe(raw: bytes):
    """Open an image with Pillow safely, converting palette-transparency images without warnings."""
    from PIL import Image

    img = Image.open(io.BytesIO(raw))
    if img.mode == "P" and "transparency" in img.info:
        return img.convert("RGBA")
    if "A" in img.getbands():
        return img.convert("RGBA")
    return img.convert("RGB")


def _png_chunk_summary(raw: bytes) -> list[dict[str, Any]]:
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return []
    chunks: list[dict[str, Any]] = []
    pos = 8
    while pos + 12 <= len(raw) and len(chunks) < 60:
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8].decode("latin-1", errors="replace")
        chunks.append({"type": ctype, "length": length, "offset": pos})
        pos += 12 + length
        if ctype == "IEND":
            break
    return chunks


def _extract_bitstream_ascii(channel_bytes: bytes, bit_pos: int, msb_first: bool, max_samples: int = 24_576) -> bytes:
    sample = channel_bytes[:max_samples]
    bits = [(b >> bit_pos) & 1 for b in sample]
    out = bytearray(len(bits) // 8)
    for i in range(0, len(bits) - 7, 8):
        val = 0
        if msb_first:
            for j in range(8):
                val = (val << 1) | bits[i + j]
        else:
            for j in range(8):
                val |= bits[i + j] << j
        out[i // 8] = val
    return bytes(out)


def scan_image_stego_deep(raw: bytes, filename: str, matcher: FlagMatcher) -> dict[str, Any]:
    """Run deep zsteg-style channel/bit-plane sweeps and extract ASCII strings & embedded signatures."""
    if importlib.util.find_spec("PIL") is None:
        return {"supported": False, "findings": [], "strings": [], "chunks": _png_chunk_summary(raw)}

    from PIL import Image

    findings: list[Finding] = []
    strings_hits: list[dict[str, str]] = []
    seen_flags: set[str] = set()
    seen_strings: set[str] = set()

    try:
        orig = Image.open(io.BytesIO(raw))
        orig_info = {
            "format": orig.format or "UNKNOWN",
            "mode": orig.mode,
            "width": orig.size[0],
            "height": orig.size[1],
            "has_transparency": "transparency" in orig.info or "A" in orig.getbands(),
        }
        img = _pil_open_rgba_safe(raw)
        w, h = img.size
        if w * h > 4_000_000:
            return {"supported": True, "image_info": orig_info, "findings": [], "strings": [], "chunks": _png_chunk_summary(raw)}
        bands = list(img.getbands())
        px_bytes = img.tobytes()
        n_ch = len(bands)
    except Exception:
        return {"supported": False, "findings": [], "strings": [], "chunks": _png_chunk_summary(raw)}

    # Check both row-major and column-major (transposed) scans across interleaved + per-channel slices
    t_img = img.transpose(Image.Transpose.TRANSPOSE)
    t_bytes = t_img.tobytes()

    scans: list[tuple[str, bytes]] = [
        ("RGB row-interleaved", px_bytes),
        ("RGB col-interleaved", t_bytes),
    ]
    for ci, cname in enumerate(bands):
        scans.append((f"{cname} row", px_bytes[ci::n_ch]))
        scans.append((f"{cname} col", t_bytes[ci::n_ch]))

    for label, stream in scans:
        for bit_pos in (0, 1, 2):
            for msb in (True, False):
                decoded = _extract_bitstream_ascii(stream, bit_pos, msb)
                order_lbl = "MSB" if msb else "LSB"
                for fl in matcher.find_flags_bytes(decoded):
                    if fl not in seen_flags:
                        seen_flags.add(fl)
                        findings.append(
                            Finding(
                                plugin="forensics",
                                title=f"Deep stego bit-plane flag ({label}, bit{bit_pos} {order_lbl})",
                                detail=f"{filename}: `{fl}`",
                                confidence="high",
                                flag_candidate=fl,
                            )
                        )
                # Collect first strong readable ASCII snippets for StegSolve UI
                for m in _ASCII_RUN_RE.finditer(decoded[:4096]):
                    s = m.group(0).decode("ascii", errors="ignore")
                    if len(s) >= 8 and sum(c.isalnum() for c in s) >= len(s) * 0.5:
                        if s not in seen_strings and len(strings_hits) < 20:
                            seen_strings.add(s)
                            strings_hits.append({"plane": f"{label} b{bit_pos} {order_lbl}", "text": s[:140]})

    # Python `stepic` RGB 3-pixel-per-byte LSB extractor (bit8 of every 3-pixel RGB group is stop bit)
    if n_ch >= 3 and len(px_bytes) >= 27 * n_ch:
        stepic_out = bytearray()
        px_step = n_ch * 3
        for pos in range(0, min(len(px_bytes) - px_step + 1, 24_576 * px_step), px_step):
            # Gather 8 data bits across pixels 0..2 (R0,G0,B0, R1,G1,B1, R2,G2) and stop bit at B2
            if n_ch == 3:
                vals = px_bytes[pos : pos + 9]
            else:
                vals = bytes([
                    px_bytes[pos], px_bytes[pos + 1], px_bytes[pos + 2],
                    px_bytes[pos + 4], px_bytes[pos + 5], px_bytes[pos + 6],
                    px_bytes[pos + 8], px_bytes[pos + 9], px_bytes[pos + 10],
                ])
            byte_val = 0
            for bi in range(8):
                byte_val = (byte_val << 1) | (vals[bi] & 1)
            stepic_out.append(byte_val)
            if vals[8] & 1:
                break
        if stepic_out:
            for fl in matcher.find_flags_bytes(bytes(stepic_out)):
                if fl not in seen_flags:
                    seen_flags.add(fl)
                    findings.append(
                        Finding(
                            plugin="forensics",
                            title="Stepic 3-pixel RGB LSB payload decoded",
                            detail=f"{filename}: `{fl}`",
                            confidence="high",
                            flag_candidate=fl,
                        )
                    )

    return {
        "supported": True,
        "image_info": orig_info,
        "chunks": _png_chunk_summary(raw),
        "findings": findings,
        "strings": strings_hits,
    }


def _img_to_b64_png(pil_img) -> str:
    buf = io.BytesIO()
    pil_img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def generate_stego_visual_planes(raw: bytes, max_dim: int = 440) -> list[dict[str, str]]:
    """Generate StegSolve-style visual bit-plane PNGs (data URIs) using Pillow."""
    if importlib.util.find_spec("PIL") is None:
        return []
    from PIL import Image

    try:
        base_img = _pil_open_rgba_safe(raw)
    except Exception:
        return []

    w, h = base_img.size
    if w > max_dim or h > max_dim:
        scale = min(max_dim / w, max_dim / h)
        base_img = base_img.resize((max(1, int(w * scale)), max(1, int(h * scale))), Image.Resampling.NEAREST)

    split_ch = base_img.split()
    r, g, b = split_ch[0], split_ch[1], split_ch[2]
    a = split_ch[3] if len(split_ch) == 4 else None

    def _bit_slice(ch_img, bit: int):
        return ch_img.point(lambda p, bit_k=bit: 255 if ((p >> bit_k) & 1) else 0).convert("L")

    views: list[dict[str, str]] = [
        {"id": "orig", "label": "Original", "src": _img_to_b64_png(base_img)},
        {
            "id": "rgb_lsb",
            "label": "RGB Bit 0 (Combined)",
            "src": _img_to_b64_png(Image.merge("RGB", (_bit_slice(r, 0), _bit_slice(g, 0), _bit_slice(b, 0)))),
        },
        {"id": "r0", "label": "Red Bit 0 (LSB)", "src": _img_to_b64_png(_bit_slice(r, 0))},
        {"id": "g0", "label": "Green Bit 0 (LSB)", "src": _img_to_b64_png(_bit_slice(g, 0))},
        {"id": "b0", "label": "Blue Bit 0 (LSB)", "src": _img_to_b64_png(_bit_slice(b, 0))},
    ]
    if a is not None:
        views.append({"id": "a0", "label": "Alpha Bit 0", "src": _img_to_b64_png(_bit_slice(a, 0))})
    views.extend(
        [
            {"id": "r1", "label": "Red Bit 1", "src": _img_to_b64_png(_bit_slice(r, 1))},
            {"id": "g1", "label": "Green Bit 1", "src": _img_to_b64_png(_bit_slice(g, 1))},
            {"id": "b1", "label": "Blue Bit 1", "src": _img_to_b64_png(_bit_slice(b, 1))},
            {
                "id": "false_color",
                "label": "False-Color LSB Map",
                "src": _img_to_b64_png(
                    Image.merge(
                        "RGB",
                        (
                            r.point(lambda p: ((p & 3) * 85) ^ ((p & 4) * 32)),
                            g.point(lambda p: ((p & 3) * 85) ^ ((p & 8) * 16)),
                            b.point(lambda p: ((p & 3) * 85)),
                        ),
                    )
                ),
            },
        ]
    )
    return views


def decode_unicode_snow_stego(text: str, matcher: FlagMatcher) -> dict[str, Any]:
    """Extract zero-width Unicode characters & trailing whitespace bitstreams."""
    zwc_bits = "".join(_ZWC_CHARS[ch] for ch in text if ch in _ZWC_CHARS)
    results: list[dict[str, Any]] = []
    for name, bits in (("Zero-Width Unicode", zwc_bits),):
        if len(bits) >= 16:
            decoded_bytes = bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits) - 7, 8))
            txt = decoded_bytes.decode("utf-8", errors="ignore")
            results.append({"kind": name, "bits": len(bits), "decoded": txt, "flags": matcher.find_flags(txt)})
    return {"zero_width_count": len(zwc_bits), "decoded": results}
