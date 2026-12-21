"""Pwn plugin: ELF/PE hardening & internals audit, C/C++ static memory-safety linter, and sandbox config auditor."""

from __future__ import annotations

import importlib.util
import re
import struct
from pathlib import Path
from typing import Any

from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin
from ctf_tool.plugins.rev import parse_elf_metadata, parse_pe_metadata

_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_INTERP = 3
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552
_PF_X = 0x1
_PF_W = 0x2

_DT_NEEDED = 1
_DT_RPATH = 15
_DT_BIND_NOW = 24
_DT_RUNPATH = 29
_DT_FLAGS = 30
_DT_FLAGS_1 = 0x6FFFFFFB
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1
_DF_1_PIE = 0x08000000

_SHF_WRITE = 0x1
_SHF_EXECINSTR = 0x4
_SHT_SYMTAB = 2
_SHT_DYNSYM = 11

_PE_MEM_EXECUTE = 0x20000000
_PE_MEM_WRITE = 0x80000000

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
    "privilege_sandbox": ("setuid", "setreuid", "setgid", "prctl", "seccomp_init", "seccomp_rule_add", "seccomp_load"),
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
        "Unchecked atoi()/strtol() passed as size argument",
        re.compile(r"\b(?:read|memcpy|memmove|malloc|calloc|fgets)\s*\([^;]*\batoi\s*\("),
        "medium",
        "Check for negative or oversized values (use `strtoul` with `errno`/range bounds) before passing as length.",
    ),
    (
        "Potential off-by-one loop condition (<= sizeof/count)",
        re.compile(r"\bfor\s*\([^;]*;\s*[A-Za-z_]\w*\s*<=\s*(?:sizeof\s*\([^)]+\)|\d+)"),
        "low",
        "Verify `<` vs `<=` loop upper bound to prevent single-element out-of-bounds writes.",
    ),
    (
        "snprintf() return value accumulated without clamping",
        re.compile(r"\+=\s*snprintf\s*\("),
        "low",
        "`snprintf` returns the would-have-written length; clamp offset to remaining buffer capacity.",
    ),
    (
        "Stack allocation via alloca()",
        re.compile(r"\balloca\s*\("),
        "low",
        "Validate allocation bounds or use heap/fixed-size buffers to avoid stack exhaustion.",
    ),
)

_CHAR_BUF_DECL_RE = re.compile(r"\b(?:char|uint8_t|unsigned\s+char)\s+([A-Za-z_]\w*)\s*\[\s*(\d+)\s*\]")
_BUF_READ_CALL_RE = re.compile(r"\b(?:read\s*\([^,]+,\s*([A-Za-z_]\w*)\s*,\s*(\d+)|fgets\s*\(\s*([A-Za-z_]\w*)\s*,\s*(\d+))")
_FREE_CALL_RE = re.compile(r"\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)\s*;")
_GLIBC_VER_RE = re.compile(rb"GLIBC_(\d+\.\d+(?:\.\d+)?)")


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
            if n_type == 5 and len(desc) >= 12:
                pr_type, pr_datasz = struct.unpack("<II", desc[:8])
                if pr_type == 0xC0000002 and pr_datasz >= 4:
                    feat = struct.unpack("<I", desc[8:12])[0]
                    ibt = bool(feat & 0x1)
                    shstk = bool(feat & 0x2)
    return {"ibt": ibt, "shstk": shstk}


def parse_elf_symbol_table(
    data: bytes,
    ei_class: int,
    endian: str,
    sections: list[dict[str, object]],
) -> dict[str, list[dict[str, object]]]:
    """Parse ELF .symtab and .dynsym function symbols with virtual addresses and sizes."""
    funcs: list[dict[str, object]] = []
    seen: set[str] = set()
    ent_size = 16 if ei_class == 1 else 24

    for sec in sections:
        stype = int(sec.get("type", 0))
        if stype not in (_SHT_SYMTAB, _SHT_DYNSYM):
            continue
        off = int(sec.get("offset", 0))
        sz = int(sec.get("size", 0))
        link = int(sec.get("link", 0))
        if link < 0 or link >= len(sections) or off <= 0 or off + sz > len(data):
            continue
        str_sec = sections[link]
        str_off = int(str_sec.get("offset", 0))
        str_sz = int(str_sec.get("size", 0))
        if str_off <= 0 or str_off + str_sz > len(data):
            continue
        strtab = data[str_off : str_off + min(str_sz, 524_288)]

        for pos in range(off, off + min(sz, 524_288), ent_size):
            if pos + ent_size > len(data):
                break
            if ei_class == 1:
                st_name, st_value, st_size, st_info, _, st_shndx = struct.unpack(
                    f"{endian}IIIBBH", data[pos : pos + 16]
                )
            else:
                st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack(
                    f"{endian}IBBHQQ", data[pos : pos + 24]
                )
            stt_type = st_info & 0xF
            if stt_type == 2 and st_name > 0:  # STT_FUNC
                name = _read_dynstr_at(strtab, st_name)
                if name and name not in seen and st_shndx != 0 and st_value != 0:
                    seen.add(name)
                    funcs.append({"name": name, "addr": f"0x{st_value:x}", "size": st_size})
                    if len(funcs) >= 80:
                        return {"functions": funcs}
    return {"functions": funcs}


def check_elf_mitigations(path: Path) -> dict[str, Any] | None:
    """Inspect ELF headers, dynamic entries, RWX segments, symbols, glibc versions, and CET."""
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
    rwx_segments: list[int] = []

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
        elif p_type == _PT_LOAD and (p_flags & (_PF_W | _PF_X)) == (_PF_W | _PF_X):
            rwx_segments.append(i)

    rwx_sections = [
        str(s["name"])
        for s in sec_details
        if (int(s.get("flags", 0)) & (_SHF_WRITE | _SHF_EXECINSTR)) == (_SHF_WRITE | _SHF_EXECINSTR)
    ]

    dynstr_blob = b""
    compiler_comment = ""
    init_array_size = 0
    for sec in sec_details:
        sname = str(sec.get("name", ""))
        s_off = int(sec.get("offset", 0))
        s_sz = int(sec.get("size", 0))
        if sname == ".dynstr" and s_off + s_sz <= len(data):
            dynstr_blob = data[s_off : s_off + min(s_sz, 262_144)]
        elif sname == ".comment" and s_off + s_sz <= len(data):
            compiler_comment = " ".join(
                p.decode("ascii", errors="ignore")
                for p in data[s_off : s_off + min(s_sz, 2048)].split(b"\x00")
                if p
            )[:120]
        elif sname in (".init_array", ".preinit_array"):
            init_array_size += s_sz

    glibc_versions = sorted(
        {m.group(1).decode("ascii") for m in _GLIBC_VER_RE.finditer(dynstr_blob)},
        key=lambda v: [int(x) for x in v.split(".")],
    )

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
    sym_info = parse_elf_symbol_table(data, ei_class, endian, sec_details)

    api_groups: dict[str, list[str]] = {}
    flagged_apis: list[str] = []
    for grp, names in _API_CATEGORIES.items():
        hits = [n for n in names if n in symbols]
        if hits:
            api_groups[grp] = hits
            flagged_apis.extend(hits)

    missing_flags: list[str] = []
    if not nx or rwx_segments or rwx_sections:
        missing_flags.append("-Wl,-z,noexecstack (enforce NX / eliminate RWX)")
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
        "rwx_segments": rwx_segments,
        "rwx_sections": rwx_sections,
        "init_array_bytes": init_array_size,
        "compiler_comment": compiler_comment,
        "max_glibc": glibc_versions[-1] if glibc_versions else None,
        "interp": interp_path or "static (no PT_INTERP)",
        "needed_libs": needed_libs,
        "rpath": rpath_vals,
        "runpath": runpath_vals,
        "defined_functions": sym_info["functions"],
        "flagged_apis": flagged_apis,
        "api_groups": api_groups,
        "recommended_compiler_flags": missing_flags,
    }


def check_pe_mitigations(path: Path) -> dict[str, Any] | None:
    """Inspect PE32/PE32+ DllCharacteristics (ASLR/DEP/CFG/NoSEH), RWX sections, DLLs, and /GS."""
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

    sec_details: list[dict[str, object]] = meta.get("section_details", [])  # type: ignore[assignment]
    rwx_sections = [
        str(s["name"])
        for s in sec_details
        if (int(s.get("characteristics", 0)) & (_PE_MEM_WRITE | _PE_MEM_EXECUTE)) == (_PE_MEM_WRITE | _PE_MEM_EXECUTE)
    ]
    dlls = sorted({m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"\b[A-Za-z0-9_-]{2,32}\.dll\b", data, re.IGNORECASE)})[:20]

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
        "rwx_sections": rwx_sections,
        "dll_refs": dlls,
    }


def audit_c_source(text: str, source: str) -> list[Finding]:
    """Static defensive security audit for C/C++ source files (APIs, buffer bounds, UAF, remediation)."""
    findings: list[Finding] = []
    lines = text.splitlines()
    buf_sizes: dict[str, int] = {}

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue

        for m_decl in _CHAR_BUF_DECL_RE.finditer(stripped):
            buf_sizes[m_decl.group(1)] = int(m_decl.group(2))

        for m_read in _BUF_READ_CALL_RE.finditer(stripped):
            bname = m_read.group(1) or m_read.group(3)
            rcount = int(m_read.group(2) or m_read.group(4))
            if bname in buf_sizes and rcount > buf_sizes[bname]:
                findings.append(
                    Finding(
                        plugin="pwn",
                        title=f"Buffer size mismatch ({bname}[{buf_sizes[bname]}] vs read {rcount} bytes)",
                        detail=f"[{source}:{lineno}] `{stripped[:120]}` -> Clamp read length to <= {buf_sizes[bname]} (or sizeof({bname}) - 1).",
                        confidence="high",
                        data={"line": lineno, "buffer": bname, "capacity": buf_sizes[bname], "requested": rcount},
                    )
                )

        m_free = _FREE_CALL_RE.search(stripped)
        if m_free:
            ptr = m_free.group(1)
            lookahead = "\n".join(lines[lineno : min(len(lines), lineno + 3)])
            if not re.search(rf"\b{re.escape(ptr)}\s*=\s*(?:NULL|0|nullptr)\b", lookahead):
                findings.append(
                    Finding(
                        plugin="pwn",
                        title=f"Dangling pointer after free({ptr})",
                        detail=f"[{source}:{lineno}] `{stripped[:120]}` -> Set `{ptr} = NULL;` immediately after `free()` to prevent UAF/double-free.",
                        confidence="low",
                        data={"line": lineno, "pointer": ptr},
                    )
                )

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

        # Unformatted non-literal printf/fprintf call check (format string defect)
        if re.search(r"\b(?:printf|dprintf)\s*\(\s*[A-Za-z_]\w*\s*\)\s*;", stripped):
            findings.append(
                Finding(
                    plugin="pwn",
                    title="Potential format-string vulnerability (non-literal format arg)",
                    detail=f"[{source}:{lineno}] `{stripped[:120]}` -> Use `printf(\"%s\", buf);` with a constant format literal.",
                    confidence="high",
                    data={"line": lineno},
                )
            )
    return findings


def audit_binary_gadget_surface(path: Path, info: dict[str, Any]) -> list[Finding]:
    """Count defensive return-oriented gadget primitives & sinks in executable ELF/PE bytes (no chain generation)."""
    if info.get("arch") not in ("x86_64", "x86", "AArch64", "ARM"):
        return []
    raw = path.read_bytes()[:4_194_304]
    code_region = raw
    exec_label = "raw-scan"
    plt_sinks: list[str] = []
    win_syms: list[str] = []

    if raw[:4] == b"\x7fELF" and importlib.util.find_spec("elftools") is not None:
        import io as _io
        from elftools.elf.elffile import ELFFile

        try:
            elf = ELFFile(_io.BytesIO(raw))
            text_sec = elf.get_section_by_name(".text")
            if text_sec is not None:
                code_region = bytes(text_sec.data())[:2_097_152]
                exec_label = ".text (pyelftools)"
            sink_set = {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf", "read", "system", "execve", "mprotect", "printf", "malloc", "free"}
            for sname in (".symtab", ".dynsym"):
                symtab = elf.get_section_by_name(sname)
                if symtab is not None:
                    for sym in symtab.iter_symbols():
                        nm = (sym.name or "").lstrip("_")
                        base_nm = nm.split("@", 1)[0]
                        if base_nm in sink_set and base_nm not in plt_sinks:
                            plt_sinks.append(base_nm)
                        if any(w in base_nm.lower() for w in ("win", "flag", "shell", "backdoor", "secret")) and base_nm not in win_syms:
                            win_syms.append(base_nm)
        except Exception:
            pass

    ret_cnt = code_region.count(b"\xc3")
    pop_rdi_cnt = code_region.count(b"\x5f\xc3")
    pop_rsi_cnt = code_region.count(b"\x5e\xc3")
    syscall_cnt = code_region.count(b"\x0f\x05") if info.get("arch") == "x86_64" else code_region.count(b"\xcd\x80")
    cs_avail = importlib.util.find_spec("capstone") is not None
    pwn_avail = importlib.util.find_spec("pwn") is not None
    cet_note = "mitigated by CET IBT/SHSTK" if (info.get("cet_ibt") and info.get("cet_shstk")) else "recommend `-fcf-protection=full`"

    out = [
        Finding(
            plugin="pwn",
            title="Control-flow / gadget density defensive audit",
            detail=(
                f"{path.name} ({info['arch']}, {exec_label}): ret={ret_cnt}, pop_rdi_ret={pop_rdi_cnt}, "
                f"pop_rsi_ret={pop_rsi_cnt}, syscall={syscall_cnt}; {cet_note} "
                f"(capstone={cs_avail}, pwntools={pwn_avail})"
            ),
            confidence="info",
            artifact_path=str(path),
            data={"ret": ret_cnt, "pop_rdi_ret": pop_rdi_cnt, "pop_rsi_ret": pop_rsi_cnt, "syscall": syscall_cnt, "sinks": plt_sinks, "win_syms": win_syms},
        )
    ]
    if plt_sinks or win_syms:
        out.append(
            Finding(
                plugin="pwn",
                title="ELF imported sinks & target symbols (pyelftools)",
                detail=f"{path.name}: sinks={plt_sinks[:12]}, target_syms={win_syms[:10]}",
                confidence="medium" if ("gets" in plt_sinks or win_syms) else "info",
                artifact_path=str(path),
                data={"sinks": plt_sinks, "win_syms": win_syms},
            )
        )
    return out


def audit_sandbox_config(text: str, source: str) -> list[Finding]:
    """Audit Dockerfile / docker-compose / xinetd challenge configs for hardening gaps."""
    findings: list[Finding] = []
    lower = text.lower()
    if "from " in lower and "user " not in lower:
        findings.append(
            Finding(
                plugin="pwn",
                title="Container configuration lacks non-root USER",
                detail=f"[{source}] Add a dedicated unprivileged `USER ctf` directive for defense-in-depth.",
                confidence="medium",
            )
        )
    if "--privileged" in lower or "privileged: true" in lower or "sys_ptrace" in lower:
        findings.append(
            Finding(
                plugin="pwn",
                title="Elevated container privileges / capabilities enabled",
                detail=f"[{source}] Avoid `privileged: true` or `SYS_PTRACE` unless strictly required.",
                confidence="medium",
            )
        )
    if "seccomp" in lower and "unconfined" in lower:
        findings.append(
            Finding(
                plugin="pwn",
                title="Container seccomp profile set to unconfined",
                detail=f"[{source}] Enable default or custom restrictive seccomp profile instead of `unconfined`.",
                confidence="medium",
            )
        )
    return findings


class PwnPlugin(BasePlugin):
    """Static binary hardening & internals auditor (ELF/PE), C/C++ memory-safety linter, and sandbox config auditor."""

    name = "pwn"
    category = "pwn"
    description = "ELF/PE hardening & internals (NX/PIE/RELRO/Canary/FORTIFY/CET/RWX/glibc/symtab), C/C++ bounds/UAF linter, and Dockerfile audit"
    priority = 45

    def applies_to(self, ctx: ChallengeContext) -> bool:
        if ctx.text and any(tok in ctx.text for tok in ("#include", "int main(", "gets(", "printf(", "FROM ")):
            return True
        return any(
            "ELF" in a.magic_type
            or "PE/" in a.magic_type
            or a.path.suffix.lower() in {".c", ".cpp", ".cc", ".h", ".hpp", ".yml", ".yaml", ".cfg"}
            or a.path.name.lower() in {"dockerfile", "xinetd.conf"}
            for a in ctx.artifacts
        )

    def run(self, ctx: ChallengeContext) -> PluginResult:
        findings: list[Finding] = []

        if ctx.text:
            if any(tok in ctx.text for tok in ("#include", "int main(", "gets(", "printf(")):
                findings.extend(audit_c_source(ctx.text, "inline C source"))
            if "FROM " in ctx.text or "privileged" in ctx.text.lower():
                findings.extend(audit_sandbox_config(ctx.text, "inline config"))

        for artifact in ctx.artifacts:
            if "ELF" in artifact.magic_type:
                info = check_elf_mitigations(artifact.path)
                if not info:
                    continue
                findings.extend(audit_binary_gadget_surface(artifact.path, info))
                findings.append(
                    Finding(
                        plugin=self.name,
                        title="ELF hardening / mitigation status",
                        detail=(
                            f"{artifact.path.name} ({info['format']} {info['arch']}): "
                            f"NX={info['nx']}, PIE={info['pie']}, RELRO={info['relro']}, "
                            f"Canary={info['canary']}, FORTIFY={info['fortify']}, "
                            f"CET(IBT={info['cet_ibt']}, SHSTK={info['cet_shstk']}), "
                            f"stripped={info['stripped']}, glibc={info['max_glibc']}, "
                            f"interp={info['needed_libs'][:3] or info['interp']}"
                        ),
                        confidence="info",
                        artifact_path=str(artifact.path),
                        data=info,
                    )
                )
                if info["rwx_segments"] or info["rwx_sections"]:
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="RWX (Writable + Executable) memory mapping detected",
                            detail=f"{artifact.path.name}: segments={info['rwx_segments']}, sections={info['rwx_sections']}",
                            confidence="high",
                            artifact_path=str(artifact.path),
                        )
                    )
                if info["defined_functions"]:
                    fn_preview = ", ".join(f"{fn['name']}@{fn['addr']}" for fn in info["defined_functions"][:12])
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="ELF function symbol table",
                            detail=f"{artifact.path.name}: {len(info['defined_functions'])} functions ({fn_preview})",
                            confidence="info",
                            artifact_path=str(artifact.path),
                            data={"functions": info["defined_functions"]},
                        )
                    )
                if info["compiler_comment"] or info["init_array_bytes"]:
                    findings.append(
                        Finding(
                            plugin=self.name,
                            title="Compiler / constructor metadata",
                            detail=f"{artifact.path.name}: comment={info['compiler_comment']!r}, init_array_bytes={info['init_array_bytes']}",
                            confidence="info",
                            artifact_path=str(artifact.path),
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
                                f"NoSEH={pe_info['no_seh']}, /GS={pe_info['gs_cookie']}, "
                                f"rwx_sections={pe_info['rwx_sections']}"
                            ),
                            confidence="info",
                            artifact_path=str(artifact.path),
                            data=pe_info,
                        )
                    )
                    if pe_info["rwx_sections"]:
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title="PE RWX section detected",
                                detail=f"{artifact.path.name}: {pe_info['rwx_sections']}",
                                confidence="high",
                                artifact_path=str(artifact.path),
                            )
                        )

            elif artifact.path.suffix.lower() in {".c", ".cpp", ".cc", ".h", ".hpp"} and artifact.size <= 512 * 1024:
                src = artifact.path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(audit_c_source(src, artifact.path.name))
            elif (
                artifact.path.name.lower() in {"dockerfile", "docker-compose.yml", "docker-compose.yaml", "xinetd.conf"}
                or artifact.path.suffix.lower() in {".yml", ".yaml"}
            ) and artifact.size <= 256 * 1024:
                cfg_txt = artifact.path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(audit_sandbox_config(cfg_txt, artifact.path.name))

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
        )
