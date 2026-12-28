"""Isolated solver execution, safe iterative artifact peeling, flag verification, and explanation builder."""

from __future__ import annotations

import gzip
import lzma
import os
import re
import struct
import subprocess
import sys
import tarfile
import zipfile
import zlib
from pathlib import Path
from typing import Any

from ctf_tool.core.flag import KNOWN_CTF_PREFIXES, is_ciphered_known_prefix
from ctf_tool.core.models import FileArtifact, Finding, PluginResult

_CODE_NOISE_PREFIXES = frozenset(
    {
        "if", "else", "for", "while", "switch", "case", "return", "struct", "union", "enum",
        "class", "void", "function", "const", "let", "var", "import", "export", "typeof",
        "define", "include", "printf", "fprintf", "sprintf", "snprintf", "color", "font",
        "style", "width", "height", "margin", "padding", "border", "display", "position",
        "background", "align", "format", "xmlns", "http", "https", "data", "json", "xml",
        "true", "false", "null", "none", "tbody", "thead", "table", "div", "span", "body",
        "html", "head", "meta", "link", "script", "title", "href", "src", "attr", "prop",
        "window", "document", "console", "object", "array", "string", "number", "boolean",
        "error", "match", "regex", "pattern", "template", "media", "keyframes", "page",
        "try", "catch", "finally", "do", "eval", "throw", "new", "delete", "with", "yield",
        "module", "namespace", "package", "trait", "impl",
        "in", "out", "on", "off", "section", "summary", "hover", "active", "focus",
        "visited", "strong", "dfn", "sup", "sub", "main", "aside", "article", "footer",
        "header", "nav", "figure", "figcaption", "kbd", "samp", "abbr", "mark", "input",
        "button", "select", "textarea", "label", "form", "svg", "canvas", "video", "audio",
        "blockquote", "pre", "code", "ul", "ol", "li", "h1", "h2", "h3", "h4", "h5", "h6",
        "th", "td", "tr", "dl", "dt", "dd", "em", "br", "hr",
    }
)


def extract_safe_intermediate_artifacts(
    artifacts: list[FileArtifact],
    work_dir: Path,
    max_files: int = 160,
    max_total_bytes: int = 64 * 1024 * 1024,
) -> tuple[list[Path], list[Path]]:
    """Safely unpack archives and single-file compressed blobs inside work_dir (bomb & traversal guarded)."""
    extracted_files: list[Path] = []
    extracted_git_dirs: list[Path] = []
    total_bytes = 0
    work_resolved = work_dir.resolve()

    def _safe_target(sub_root: Path, rel_name: str) -> Path | None:
        clean = rel_name.replace("\\", "/").lstrip("/")
        if not clean or ".." in Path(clean).parts:
            return None
        dest = (sub_root / clean).resolve()
        if not str(dest).startswith(str(work_resolved)):
            return None
        return dest

    for idx, art in enumerate(artifacts):
        if len(extracted_files) >= max_files or total_bytes >= max_total_bytes:
            break
        src = art.path
        if not src.is_file():
            continue
        sub_root = work_dir / f"layer_{idx}_{src.stem[:24]}"
        sfx = src.suffix.lower()
        name_low = src.name.lower()
        mtype = art.magic_type.lower()

        # 1. TAR archives (.tar, .tar.gz, .tgz, .tar.xz, .tar.bz2)
        is_tar = "tar archive" in mtype or ".tar" in name_low or sfx == ".tgz"
        if is_tar:
            try:
                if tarfile.is_tarfile(src):
                    sub_root.mkdir(parents=True, exist_ok=True)
                    with tarfile.open(src, "r:*") as tf:
                        for member in tf.getmembers():
                            if len(extracted_files) >= max_files or total_bytes >= max_total_bytes:
                                break
                            if not member.isfile() or member.issym() or member.islnk():
                                continue
                            if member.size <= 0 or member.size > 16 * 1024 * 1024:
                                continue
                            dest = _safe_target(sub_root, member.name)
                            if dest is None:
                                continue
                            f_obj = tf.extractfile(member)
                            if f_obj is None:
                                continue
                            blob = f_obj.read(16 * 1024 * 1024 + 1)
                            if len(blob) > 16 * 1024 * 1024 or total_bytes + len(blob) > max_total_bytes:
                                continue
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(blob)
                            total_bytes += len(blob)
                            # Keep .git / bare-git repos noted for inspect_git_repo without flooding file list
                            norm_m = member.name.replace("\\", "/")
                            if "/.git/" in norm_m or norm_m.startswith(".git/"):
                                git_root = dest
                                while git_root.name != ".git" and git_root != sub_root:
                                    git_root = git_root.parent
                                repo_parent = git_root.parent
                                if git_root.name == ".git" and repo_parent not in extracted_git_dirs:
                                    extracted_git_dirs.append(repo_parent)
                            elif "/objects/" in norm_m or norm_m.startswith("objects/"):
                                git_root = dest
                                while git_root.name != "objects" and git_root != sub_root:
                                    git_root = git_root.parent
                                if git_root.name == "objects" and git_root.parent not in extracted_git_dirs:
                                    extracted_git_dirs.append(git_root.parent)
                            else:
                                extracted_files.append(dest)
                    continue
            except (tarfile.TarError, lzma.LZMAError, gzip.BadGzipFile, OSError, EOFError, ValueError):
                pass

        # 2. ZIP archives
        if "zip" in mtype or sfx == ".zip":
            try:
                if zipfile.is_zipfile(src):
                    sub_root.mkdir(parents=True, exist_ok=True)
                    with zipfile.ZipFile(src, "r") as zf:
                        for info in zf.infolist():
                            if len(extracted_files) >= max_files or total_bytes >= max_total_bytes:
                                break
                            if info.is_dir() or (info.flag_bits & 0x1):
                                continue
                            if info.file_size <= 0 or info.file_size > 48 * 1024 * 1024:
                                continue
                            dest = _safe_target(sub_root, info.filename)
                            if dest is None:
                                continue
                            blob = zf.read(info.filename)
                            if total_bytes + len(blob) > max_total_bytes:
                                continue
                            dest.parent.mkdir(parents=True, exist_ok=True)
                            dest.write_bytes(blob)
                            total_bytes += len(blob)
                            extracted_files.append(dest)
                    continue
            except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
                pass
            # Raw local-file-header fallback for malformed ZIPs (e.g. corrupt EOCD/central dir)
            try:
                if src.stat().st_size <= 48 * 1024 * 1024:
                    raw_zip = src.read_bytes()
                    pos = 0
                    idx = 0
                    while len(extracted_files) < max_files and total_bytes < max_total_bytes:
                        pos = raw_zip.find(b"PK\x03\x04", pos)
                        if pos < 0 or pos + 30 > len(raw_zip):
                            break
                        flags, method, _, _, _, comp_sz, _uncomp_sz, fn_len, ex_len = struct.unpack(
                            "<HHHHIIIHH", raw_zip[pos + 6 : pos + 30]
                        )
                        data_start = pos + 30 + fn_len + ex_len
                        if (flags & 0x1) or fn_len == 0 or fn_len > 512 or data_start > len(raw_zip):
                            pos += 4
                            continue
                        member_name = raw_zip[pos + 30 : pos + 30 + fn_len].decode("utf-8", errors="replace")
                        if member_name.endswith("/"):
                            pos = data_start
                            continue
                        blob = b""
                        try:
                            if comp_sz > 0 and data_start + comp_sz <= len(raw_zip) and comp_sz <= 16 * 1024 * 1024:
                                chunk = raw_zip[data_start : data_start + comp_sz]
                                if method == 0:
                                    blob = chunk
                                elif method == 8:
                                    blob = zlib.decompress(chunk, -zlib.MAX_WBITS)
                            elif method == 8 and data_start < len(raw_zip):
                                dec = zlib.decompressobj(-zlib.MAX_WBITS)
                                blob = dec.decompress(
                                    raw_zip[data_start : min(len(raw_zip), data_start + 8 * 1024 * 1024)],
                                    8 * 1024 * 1024,
                                )
                        except zlib.error:
                            blob = b""
                        if 0 < len(blob) <= 16 * 1024 * 1024 and total_bytes + len(blob) <= max_total_bytes:
                            sub_root.mkdir(parents=True, exist_ok=True)
                            dest = _safe_target(sub_root, member_name or f"raw_member_{idx}.bin")
                            if dest is not None and not dest.exists():
                                dest.parent.mkdir(parents=True, exist_ok=True)
                                dest.write_bytes(blob)
                                total_bytes += len(blob)
                                extracted_files.append(dest)
                                idx += 1
                        pos = data_start + (comp_sz if comp_sz > 0 and data_start + comp_sz <= len(raw_zip) else 4)
            except OSError:
                pass

        # 3. Single-file XZ or GZIP stream (e.g., main.exe.xz, win-exec-1.exe.xz)
        if ("xz archive" in mtype or sfx == ".xz") and ".tar" not in name_low:
            try:
                raw = lzma.decompress(src.read_bytes())
                if 0 < len(raw) <= 16 * 1024 * 1024 and total_bytes + len(raw) <= max_total_bytes:
                    sub_root.mkdir(parents=True, exist_ok=True)
                    out_name = src.stem if sfx == ".xz" else f"{src.name}.unxz"
                    dest = _safe_target(sub_root, out_name)
                    if dest is not None:
                        dest.write_bytes(raw)
                        total_bytes += len(raw)
                        extracted_files.append(dest)
            except (lzma.LZMAError, OSError):
                pass
        elif ("gzip archive" in mtype or sfx == ".gz") and ".tar" not in name_low:
            try:
                raw = gzip.decompress(src.read_bytes())
                if 0 < len(raw) <= 16 * 1024 * 1024 and total_bytes + len(raw) <= max_total_bytes:
                    sub_root.mkdir(parents=True, exist_ok=True)
                    out_name = src.stem if sfx == ".gz" else f"{src.name}.ungz"
                    dest = _safe_target(sub_root, out_name)
                    if dest is not None:
                        dest.write_bytes(raw)
                        total_bytes += len(raw)
                        extracted_files.append(dest)
            except (gzip.BadGzipFile, OSError, EOFError):
                pass

    return extracted_files, extracted_git_dirs


def verify_flag_candidate(
    candidate: str,
    flag_prefix: str | None,
    finding: Finding,
) -> dict[str, Any]:
    """Evaluate a flag candidate's syntax, noise likelihood, and provenance confidence."""
    reasons: list[str] = []
    if "{" not in candidate or not candidate.endswith("}"):
        return {
            "flag": candidate,
            "verified": False,
            "confidence_score": 0.0,
            "plugin": finding.plugin,
            "evidence": finding.title,
            "rejected_reason": "Missing brace wrapper",
        }

    prefix_part, rest = candidate.split("{", 1)
    inner = rest[:-1]
    p_low = prefix_part.lower()

    if not inner or any(ord(ch) < 32 or ord(ch) > 126 for ch in inner):
        return {
            "flag": candidate,
            "verified": False,
            "confidence_score": 0.0,
            "plugin": finding.plugin,
            "evidence": finding.title,
            "rejected_reason": "Non-printable inner characters",
        }

    inner_stripped = inner.strip().lower()
    if (
        inner_stripped in {"...", "redacted", "placeholder", "your_flag_here", "flag_here", "example", "phrase", "decrypted_message", "xxx", "xxxx", "test"}
        or re.fullmatch(r"\.{2,}|x{3,}|<[^>]{2,80}>", inner_stripped)
    ):
        return {
            "flag": candidate,
            "verified": False,
            "confidence_score": 0.05,
            "plugin": finding.plugin,
            "evidence": finding.title,
            "rejected_reason": "Template placeholder string",
        }

    if (
        p_low in _CODE_NOISE_PREFIXES
        or inner.startswith(("%", "#"))
        or "%}" in candidate
        or (":" in inner and ";" in inner)
        or (
            not flag_prefix
            and ":" in inner
            and not inner.lower().startswith(("http:", "https:"))
            and (
                "," in inner
                or "!0" in inner
                or "!1" in inner
                or re.fullmatch(r"[a-zA-Z-]{2,24}:[0-9a-zA-Z_.#%!-]+", inner)
            )
        )
        or any(tok in inner for tok in ("<?", "?>", "$_", "->", "=>", "::", "&&", "||", "  "))
    ):
        return {
            "flag": candidate,
            "verified": False,
            "confidence_score": 0.05,
            "plugin": finding.plugin,
            "evidence": finding.title,
            "rejected_reason": f"Code/template/CSS token ({prefix_part})",
        }

    # Speculative single-byte XOR / memory dumps without explicit prefix match can hit code tokens
    if re.fullmatch(r"\d+(?:,\d+)?", inner) and len(prefix_part) <= 3:
        return {
            "flag": candidate,
            "verified": False,
            "confidence_score": 0.1,
            "plugin": finding.plugin,
            "evidence": finding.title,
            "rejected_reason": "Likely regex quantifier / code brace pattern",
        }

    base_conf = {"high": 0.9, "medium": 0.7, "low": 0.55, "info": 0.55}.get(finding.confidence, 0.55)
    title_low = finding.title.lower()
    if any(k in title_low for k in ("decrypted", "recovered", "direct flag", "ihdr", "decoded", "archive member", "lsb")):
        base_conf = max(base_conf, 0.85)
        reasons.append("high-signal provenance")

    if flag_prefix:
        if prefix_part == flag_prefix:
            base_conf = min(1.0, base_conf + 0.1)
            reasons.append("exact flag_prefix match")
        elif p_low == flag_prefix.lower():
            base_conf = min(0.95, base_conf + 0.05)
            reasons.append("case-insensitive flag_prefix match")
        else:
            # Explicit expected prefix was supplied; different Caesar-shifted prefixes are decoys
            if "caesar" in title_low or "rot13" in title_low or "atbash" in title_low or "rot47" in title_low:
                return {
                    "flag": candidate,
                    "verified": False,
                    "confidence_score": 0.1,
                    "plugin": finding.plugin,
                    "evidence": finding.title,
                    "rejected_reason": f"Transform prefix {prefix_part!r} mismatches requested {flag_prefix!r}",
                }
            base_conf *= 0.65
            reasons.append(f"prefix mismatch ({prefix_part} != {flag_prefix})")

    # Reject undeciphered ciphered flags (e.g., npnqrzl{...} = ROT13(academy{...}))
    if not flag_prefix and is_ciphered_known_prefix(prefix_part) and not any(
        k in title_low for k in ("decryption", "decrypted", "rot13", "caesar(", "atbash", "vigenere", "substitution")
    ):
        return {
            "flag": candidate,
            "verified": False,
            "confidence_score": 0.15,
            "plugin": finding.plugin,
            "evidence": finding.title,
            "rejected_reason": f"Prefix {prefix_part!r} appears to be a ciphered CTF prefix",
        }

    # Reject noisy classical/XOR transform hits on source/binary garbage when prefix isn't explicit
    is_classical_transform = any(
        k in title_low
        for k in ("rot47", "railfence(", "reverse", "atbash", "caesar(", "affine(", "rot13", "substitution", "vigenere")
    )
    if is_classical_transform and (
        not re.fullmatch(r"[A-Za-z0-9_!?\-.@']+", inner)
        or (not flag_prefix and p_low not in KNOWN_CTF_PREFIXES)
    ):
        return {
            "flag": candidate,
            "verified": False,
            "confidence_score": 0.1,
            "plugin": finding.plugin,
            "evidence": finding.title,
            "rejected_reason": "Classical transform hit lacks known flag prefix or valid flag characters",
        }

    if "xor" in title_low and not flag_prefix and p_low not in KNOWN_CTF_PREFIXES:
        if (
            len(inner) < 6
            or not re.fullmatch(r"[A-Za-z]{3,12}", prefix_part)
            or not re.fullmatch(r"[A-Za-z0-9_!?\-.@ ]+", inner)
            or not re.search(r"[A-Za-z]{3,}", inner)
        ):
            return {
                "flag": candidate,
                "verified": False,
                "confidence_score": 0.1,
                "plugin": finding.plugin,
                "evidence": finding.title,
                "rejected_reason": "Speculative XOR hit lacks standard flag prefix or readable inner payload",
            }

    # Penalize random Caesar shifts on arbitrary strings unless short/sensible or matched prefix
    if "caesar(" in title_low and not flag_prefix and not re.search(r"[a-z]{3,}|_", inner):
        base_conf *= 0.6
        reasons.append("unverified caesar shift")

    return {
        "flag": candidate,
        "verified": base_conf >= 0.5,
        "confidence_score": round(base_conf, 3),
        "plugin": finding.plugin,
        "evidence": finding.title,
        "reasons": reasons,
    }


def run_python_solver_isolated(
    code: str,
    timeout_s: float = 5.0,
    work_dir: Path | None = None,
    allow_network: bool = False,
) -> tuple[int, str, str]:
    """Execute a constrained Python helper snippet in an isolated subprocess with strict timeout."""
    guard = (
        "import socket\n"
        "def _blocked(*_a, **_kw): raise RuntimeError('Network disabled in isolated solver')\n"
        "socket.socket = _blocked\n"
        "socket.create_connection = _blocked\n"
        if not allow_network
        else ""
    )
    payload = guard + code
    clean_env = {
        "PATH": os.environ.get("PATH", ""),
        "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
        "TEMP": os.environ.get("TEMP", ""),
        "TMP": os.environ.get("TMP", ""),
        "PYTHONIOENCODING": "utf-8",
    }
    proc = subprocess.run(
        [sys.executable, "-I", "-c", payload],
        cwd=str(work_dir) if work_dir else None,
        env=clean_env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return proc.returncode, proc.stdout[:262_144], proc.stderr[:65_536]


def build_solution_explanation(
    classification: dict[str, Any],
    strategy: list[dict[str, Any]],
    results: list[PluginResult],
    verified_flags: list[dict[str, Any]],
    iterations: int,
) -> str:
    """Produce a concise reproducible summary explaining triage, solver order, and verification."""
    primary = classification.get("primary_category", "misc")
    top3 = classification.get("top_categories", [primary])
    ran_plugins = [r.plugin_name for r in results if r.ran]
    accepted = [v for v in verified_flags if v.get("verified")]
    lines = [
        f"Classification: {primary} (top-3: {', '.join(top3)})",
        f"Iterations executed: {iterations} | Active solvers: {', '.join(ran_plugins) or 'none'}",
    ]
    if strategy:
        top_h = "; ".join(f"{h['plugin_name']} ({h['priority_score']})" for h in strategy[:4])
        lines.append(f"Planned hypotheses: {top_h}")
    if accepted:
        proofs = "; ".join(
            f"{v['flag']} via {v['plugin']}:{v['evidence']} (conf={v['confidence_score']})"
            for v in accepted[:3]
        )
        lines.append(f"Verified flags: {proofs}")
    else:
        lines.append("Verified flags: none recovered automatically.")
    return " | ".join(lines)
