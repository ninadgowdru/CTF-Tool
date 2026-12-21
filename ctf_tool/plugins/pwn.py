"""Pwn plugin: static ELF/PE binary hardening audit (NX/PIE/RELRO/Canary/FORTIFY/CET/RPATH/ASLR/CFG) and C/C++ source security linter."""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin
from ctf_tool.plugins.rev import parse_elf_metadata, parse_pe_metadata

_PT_DYNAMIC = 2
_PT_INTERP = 3
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552
_PF_X = 0x1

_DT_NEEDED = 1
_DT_RPATH = 15
_DT_BIND_NOW = 24
_DT_RUNPATH = 29
_DT_FLAGS = 30
_DT_FLAGS_1 = 0x6FFFFFFB
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_DF_1_PIE = 0x08000000

_FORTIFY_SYMBOLS = {
    "__printf_chk", "__fprintf_chk", "__sprintf_chk", "__snprintf_chk",
    "__strcpy_chk", "__strcat_chk", "__memcpy_chk", "__memmove_chk",
    "__gets_chk", "__fgets_chk", "__read_chk", "__recv_chk",
}

_API_CATEGORIES: dict[str, tuple[str, ...]] = {
    "unbounded_input": ("gets", "scanf", "sscanf", "fscanf"),
    "unbounded_copy": ("strcpy", "strcat", "sprintf", "vsprintf"),
    "exec_spawn": ("system", "popen", "execve", "execl", "execlp"),
    "format_api": ("printf", "fprintf", "vprintf", "syslog"),
    "heap_alloc": ("malloc", "calloc", "realloc", "free"),
    "privilege_sandbox": ("setuid", "setreuid", "setgid", "prctl", "seccomp_init"),
}

_C_SOURCE_RULES: tuple[tuple[str, re.Pattern[str], str, str], ...] = (
    (
        "Unbounded gets() usage",
        re.compile(r"\bgets\s*\("),
        "high",
        "Replace `gets(buf)` with `fgets(buf, sizeof(buf), stdin)` to prevent stack buffer overflow.",
    ),
    (
        "Unbounded strcpy/strcat/sprintf/vsprintf",
        re.compile(r"\b(?:strcpy|strcat|sprintf|vsprintf)\s*\("),
        "medium",
        "Replace with bounds-checked `snprintf()` or explicit length-bounded copies.",
    ),
    (
        "Unbounded %s format specifier in scanf/sscanf",
        re.compile(r"\b(?:scanf|sscanf|fscanf)\s*\([^;]*%s"),
        "medium",
        "Specify maximum width in format string (e.g. `%63s`) or use `fgets()`.",
    ),
    (
        "Potential non-constant format string in printf/fprintf/syslog",
        re.compile(r"\b(?:printf|fprintf|syslog)\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_]*\s*,\s*)?[A-Za-z_][A-Za-z0-9_.\[\]]*\s*\)"),
        "medium",
        "Pass a constant format literal such as `printf(\"%s\", buf)` instead of a variable format string.",
    ),
    (
        "Shell invocation via system()/popen()",
        re.compile(r"\b(?:system|popen)\s*\("),
        "medium",
        "Avoid invoking `/bin/sh` with untrusted input; prefer parameterized `execve()` or direct APIs.",
    ),
    (
        "Heap allocation with multiplication (integer-overflow risk)",
        re.compile(r"\bmalloc\s*\([^)]*\*[^)]*\)"),
        "low",
        "Validate multiplication bounds before `malloc(count * size)` (or use `calloc(count, size)`).",
    ),
    (
        "Stack allocation via alloca()",
        re.compile(r"\balloca\s*\("),
        "low",
        "Validate allocation bounds or use heap/fixed-size buffers to avoid stack exhaustion.",
    ),
)


def _read_dynstr_at(dynstr: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(dynstr):
        return ""
    end = dynstr.find(b"\x00", offset)
    return dynstr[offset:end].decode("ascii", errors="ignore") if end != -1 else ""


def _parse_cet_features(data: bytes, sections: list[dict[str, object]]) -> dict[str, bool]:
    """Parse .note.gnu.property for Intel CET IBT and SHSTK flags."""
    ibt = False
    shstk = False
    for sec in sections:
        if sec["name"] != ".note.gnu.property":
            continue
        off = int(sec["offset"])
        sz = int(sec["size"])
        if off < 0 or off + sz > len(data):
            continue
        blob = data[off : off + sz]
        pos = 0
        while pos + 12 <= len(blob):
            n_namesz, n_descsz, n_type = struct.unpack("<III", blob[pos : pos + 12])
            pos += 12
            name_aligned = (n_namesz + 3) & ~3
            desc_aligned = (n_descsz + 3) & ~3
            if pos + name_aligned + desc_aligned > len(blob):
                break
            desc = blob[pos + name_aligned : pos + name_aligned + n_descsz]
            pos += name_aligned + desc_aligned
            if n_type == 5 and len(desc) >= 12:  # NT_GNU_PROPERTY_TYPE_0
                pr_type, pr_datasz = struct.unpack("<II", desc[:8])
                if pr_type == 0xC0000002 and pr_datasz >= 4:
                    feat = struct.unpack("<I", desc[8:12])[0]
                    ibt = bool(feat & 0x1)
                    shstk = bool(feat & 0x2)
    return {"ibt": ibt, "shstk": shstk}


def check_elf_mitigations(path: Path) -> dict[str, Any] | None:
    """Inspect ELF headers, dynamic entries, notes, and symbols for full security posture."""
    data = path.read_bytes()
    meta = parse_elf_metadata(data)
    if not meta:
        return None

    ei_class = data[4]
    endian = "<" if data[5] == 1 else ">"
    e_phoff = int(meta["e_phoff"])  # type: ignore[arg-type]
    e_phentsize = int(meta["e_phentsize"])  # type: ignore[arg-type]
    e_phnum = int(meta["e_phnum"])  # type: ignore[arg-type]
    sec_details: list[dict[str, object]] = meta.get("section_details", [])  # type: ignore[assignment]

    nx = False
    relro = "None"
    has_gnu_relro = False
    dyn_offset = 0
    dyn_size = 0
    interp_path: str | None = None

    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + e_phentsize > len(data):
            break
        if ei_class == 1:
            p_type, p_offset, _, _, p_filesz, _, p_flags, _ = struct.unpack(
                f"{endian}IIIIIIII", data[off : off + 32]
            )
        else:
            p_type, p_flags, p_offset, _, _, p_filesz, _, _ = struct.unpack(
                f"{endian}IIQQQQQQ", data[off : off + 56]
            )

        if p_type == _PT_GNU_STACK:
            nx = (p_flags & _PF_X) == 0
        elif p_type == _PT_GNU_RELRO:
            has_gnu_relro = True
        elif p_type == _PT_DYNAMIC:
            dyn_offset = p_offset
            dyn_size = p_filesz
        elif p_type == _PT_INTERP and p_offset + p_filesz <= len(data):
            interp_path = data[p_offset : p_offset + p_filesz].split(b"\x00", 1)[0].decode("ascii", errors="ignore")

    # Grab raw .dynstr for RPATH/RUNPATH/DT_NEEDED resolution
    dynstr_blob = b""
    for sec in sec_details:
        if sec["name"] == ".dynstr":
            s_off = int(sec["offset"])
            s_sz = int(sec["size"])
            dynstr_blob = data[s_off : s_off + min(s_sz, 262_144)]
            break

    rpath_vals: list[str] = []
    runpath_vals: list[str] = []
    needed_libs: list[str] = []
    has_pie_flag = False
    has_bind_now = False

    if dyn_offset and dyn_offset + dyn_size <= len(data):
        entry_size = 8 if ei_class == 1 else 16
        fmt = f"{endian}iI" if ei_class == 1 else f"{endian}qQ"
        for off in range(dyn_offset, dyn_offset + dyn_size, entry_size):
            if off + entry_size > len(data):
                break
            d_tag, d_val = struct.unpack(fmt, data[off : off + entry_size])
            if d_tag == 0:
                break
            if d_tag == _DT_BIND_NOW or (d_tag == _DT_FLAGS and (d_val & _DF_BIND_NOW)):
                has_bind_now = True
            elif d_tag == _DT_FLAGS_1:
                if d_val & _DF_1_NOW:
                    has_bind_now = True
                if d_val & _DF_1_PIE:
                    has_pie_flag = True
            elif d_tag == _DT_RPATH and dynstr_blob:
                val = _read_dynstr_at(dynstr_blob, d_val)
                if val:
                    rpath_vals.append(val)
            elif d_tag == _DT_RUNPATH and dynstr_blob:
                val = _read_dynstr_at(dynstr_blob, d_val)
                if val:
                    runpath_vals.append(val)
            elif d_tag == _DT_NEEDED and dynstr_blob:
                lib = _read_dynstr_at(dynstr_blob, d_val)
                if lib and len(needed_libs) < 20:
                    needed_libs.append(lib)

    if has_gnu_relro:
        relro = "Full" if has_bind_now else "Partial"

    pie = bool(meta["e_type_raw"] == 3 or has_pie_flag)
    symbols = set(meta["symbols"])  # type: ignore[arg-type]
    canary = "__stack_chk_fail" in symbols or "__stack_chk_guard" in symbols
    fortified = sorted(symbols & _FORTIFY_SYMBOLS)
    cet = _parse_cet_features(data, sec_details)
    sections_list = [str(s) for s in meta["sections"]]  # type: ignore[arg-type]
    stripped = ".symtab" not in sections_list

    api_groups: dict[str, list[str]] = {}
    flagged_apis: list[str] = []
    for grp, names in _API_CATEGORIES.items():
        hits = [n for n in names if n in symbols]
        if hits:
            api_groups[grp] = hits
            flagged_apis.extend(hits)

    missing_flags: list[str] = []
    if not nx:
        missing_flags.append("-Wl,-z,noexecstack (enable NX)")
    if not pie:
        missing_flags.append("-fPIE -pie (enable PIE/ASLR)")
    if relro != "Full":
        missing_flags.append("-Wl,-z,relro,-z,now (enable Full RELRO)")
    if not canary:
        missing_flags.append("-fstack-protector-strong (enable Stack Canary)")
    if not fortified:
        missing_flags.append("-D_FORTIFY_SOURCE=2 -O2 (enable FORTIFY)")

    return {
        "arch": meta["arch"],
        "format": meta["format"],
        "nx": nx,
        "pie": pie,
        "relro": relro,
        "canary": canary,
        "fortify": bool(fortified),
        "fortified_symbols": fortified,
        "cet_ibt": cet["ibt"],
        "cet_shstk": cet["shstk"],
        "stripped": stripped,
        "interp": interp_path or "static (no PT_INTERP)",
        "needed_libs": needed_libs,
        "rpath": rpath_vals,
        "runpath": runpath_vals,
        "flagged_apis": flagged_apis,
        "api_groups": api_groups,
        "recommended_compiler_flags": missing_flags,
    }


def check_pe_mitigations(path: Path) -> dict[str, Any] | None:
    """Inspect PE32/PE32+ DllCharacteristics (ASLR/DEP/CFG/NoSEH) and /GS cookie indicators."""
    data = path.read_bytes()
    meta = parse_pe_metadata(data)
    if not meta:
        return None
    e_lfanew = struct.unpack("<I", data[0x3C:0x40])[0]
    opt_off = e_lfanew + 24
    if opt_off + 0x48 > len(data):
        return None
    dll_chars = struct.unpack("<H", data[opt_off + 0x46 : opt_off + 0x48])[0]
    gs_cookie = b"__security_cookie" in data or b"__report_gsfailure" in data

    return {
        "format": meta["format"],
        "arch": meta["arch"],
        "aslr": bool(dll_chars & 0x0040),
        "high_entropy_va": bool(dll_chars & 0x0020),
        "dep_nx": bool(dll_chars & 0x0100),
        "cfg": bool(dll_chars & 0x4000),
        "force_integrity": bool(dll_chars & 0x0080),
        "no_seh": bool(dll_chars & 0x0400),
        "gs_cookie": gs_cookie,
    }


def audit_c_source(text: str, source: str) -> list[Finding]:
    """Static defensive security audit for C/C++ source files with remediation advice."""
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        for title, pattern, conf, remediation in _C_SOURCE_RULES:
            if pattern.search(stripped):
                findings.append(
                    Finding(
                        plugin="pwn",
                        title=title,
                        detail=f"[{source}:{lineno}] `{stripped[:120]}` -> {remediation}",
                        confidence=conf,
                        data={"line": lineno, "remediation": remediation},
                    )
                )
    return findings


class PwnPlugin(BasePlugin):
    """Static binary hardening auditor (ELF/PE mitigations, RPATH, CET, FORTIFY) and C/C++ security linter."""

    name = "pwn"
    category = "pwn"
    description = "ELF/PE hardening checker (NX/PIE/RELRO/Canary/FORTIFY/CET/RPATH/ASLR/CFG) and C/C++ source audit"
    priority = 45

    def applies_to(self, ctx: ChallengeContext) -> bool:
        if ctx.text and any(tok in ctx.text for tok in ("#include", "int main(", "gets(", "printf(")):
            return True
        return any(
            "ELF" in a.magic_type
            or "PE/" in a.magic_type
            or a.path.suffix.lower() in {".c", ".cpp", ".cc", ".h", ".hpp"}
            for a in ctx.artifacts
        )

    def run(self, ctx: ChallengeContext) -> PluginResult:
        findings: list[Finding] = []

        if ctx.text and any(tok in ctx.text for tok in ("#include", "int main(", "gets(", "printf(")):
            findings.extend(audit_c_source(ctx.text, "inline C source"))

        for artifact in ctx.artifacts:
            if "ELF" in artifact.magic_type:
                info = check_elf_mitigations(artifact.path)
                if not info:
                    continue
                findings.append(
                    Finding(
                        plugin=self.name,
                        title="ELF hardening / mitigation status",
                        detail=(
                            f"{artifact.path.name} ({info['format']} {info['arch']}): "
                            f"NX={info['nx']}, PIE={info['pie']}, RELRO={info['relro']}, "
                            f"Canary={info['canary']}, FORTIFY={info['fortify']}, "
                            f"CET(IBT={info['cet_ibt']}, SHSTK={info['cet_shstk']}), "
                            f"stripped={info['stripped']}, interp={info['needed_libs'][:3] or info['interp']}"
                        ),
                        confidence="info",
                        artifact_path=str(artifact.path),
                        data=info,
                    )
                )
                if info["rpath"] or info["runpath"]:
                    paths = info["rpath"] + info["runpath"]
                    insecure = any(p in (".", "") or p.startswith(("/tmp", "./", "../")) for p in paths)
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="ELF RPATH/RUNPATH configured",
                            detail=f"{artifact.path.name}: {paths}" + (" (insecure relative/writable path)" if insecure else ""),
                            confidence="medium" if insecure else "info",
                            artifact_path=str(artifact.path),
                        )
                    )
                apis = info["flagged_apis"]
                if apis:
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="Sensitive/legacy C library symbols imported",
                            detail=f"{artifact.path.name} groups={info['api_groups']}",
                            confidence="low",
                            artifact_path=str(artifact.path),
                            data={"apis": apis, "api_groups": info["api_groups"]},
                        )
                    )
                if info["recommended_compiler_flags"]:
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="Recommended compiler hardening flags",
                            detail="; ".join(info["recommended_compiler_flags"]),
                            confidence="info",
                            artifact_path=str(artifact.path),
                        )
                    )

            elif "PE/" in artifact.magic_type:
                pe_info = check_pe_mitigations(artifact.path)
                if pe_info:
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="PE hardening / mitigation status",
                            detail=(
                                f"{artifact.path.name} ({pe_info['format']} {pe_info['arch']}): "
                                f"ASLR={pe_info['aslr']}, HighEntropyVA={pe_info['high_entropy_va']}, "
                                f"DEP/NX={pe_info['dep_nx']}, CFG={pe_info['cfg']}, "
                                f"NoSEH={pe_info['no_seh']}, /GS={pe_info['gs_cookie']}"
                            ),
                            confidence="info",
                            artifact_path=str(artifact.path),
                            data=pe_info,
                        )
                    )

            elif artifact.path.suffix.lower() in {".c", ".cpp", ".cc", ".h", ".hpp"} and artifact.size <= 512 * 1024:
                src = artifact.path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(audit_c_source(src, artifact.path.name))

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
        )
