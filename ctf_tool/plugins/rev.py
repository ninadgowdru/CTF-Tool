"""Rev plugin: static ELF/PE/Mach-O/.NET/JVM/DEX/WASM/PYC inspector, stack-string decoder, and rodata XOR recovery."""

from __future__ import annotations

import difflib
import dis
import marshal
import re
import struct
import types
import zipfile
import zlib
from pathlib import Path
from typing import Any

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin
from ctf_tool.plugins.rev_solvers import (
    disassemble_and_recover_native,
    extract_packed_int_constants,
    run_ghidra_headless_optional,
    solve_asm_source,
    solve_binary_with_angr_auto,
    solve_byte_constraints,
)

_ELF_MACHINES = {
    0x03: "x86",
    0x28: "ARM",
    0x3E: "x86_64",
    0xB7: "AArch64",
    0xF3: "RISC-V",
}

_ELF_TYPES = {
    1: "ET_REL (Relocatable)",
    2: "ET_EXEC (Executable)",
    3: "ET_DYN (Shared/PIE)",
    4: "ET_CORE (Core)",
}

_PE_MACHINES = {
    0x014C: "x86 (i386)",
    0x8664: "x86_64 (AMD64)",
    0x01C4: "ARMv7",
    0xAA64: "ARM64",
}

_MACHO_CPUS = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM",
    0x0100000C: "ARM64",
}

_PYC_MAGICS = {
    3413: "Python 3.8",
    3425: "Python 3.9",
    3439: "Python 3.10",
    3495: "Python 3.11",
    3531: "Python 3.12",
    3571: "Python 3.13",
}

_JAVA_VERSIONS = {
    52: "Java 8",
    55: "Java 11",
    61: "Java 17",
    65: "Java 21",
}

_HEX_ARRAY_RE = re.compile(r"(?:0x[0-9a-fA-F]{1,2}\s*,\s*){5,}0x[0-9a-fA-F]{1,2}")
_DEC_ARRAY_RE = re.compile(r"(?:\b\d{1,3}\b\s*,\s*){5,}\b\d{1,3}\b")
_CLEAN_FLAG_BODY_RE = re.compile(r"^[A-Za-z0-9_\-!?.,:@/+= ]{4,96}$")
_CLEAN_FLAG_PFX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,15}$")


def _is_plausible_xored_flag(flag: str, strict_prefix: bool) -> bool:
    """Filter out random-byte noise that accidentally forms `{...}` under XOR."""
    if "{" not in flag or not flag.endswith("}"):
        return False
    pfx, rest = flag.split("{", 1)
    inner = rest[:-1]
    if strict_prefix and not _CLEAN_FLAG_PFX_RE.fullmatch(pfx):
        return False
    if len(inner) < 6 or inner.lower().startswith(pfx.lower()[:4]):
        return False
    if len(inner) <= 10 and difflib.SequenceMatcher(None, inner.lower(), pfx.lower()).ratio() > 0.55:
        return False
    if not _CLEAN_FLAG_BODY_RE.fullmatch(inner):
        return False
    # Require majority alphanumeric/underscore (reject random punctuation runs)
    alnum = sum(1 for c in inner if c.isalnum() or c == "_")
    return alnum / len(inner) >= 0.75


def _read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, pos


def _scan_xor_and_crib(
    blob: bytes,
    matcher: FlagMatcher,
    source: str,
    prefix: str | None = None,
) -> list[Finding]:
    """Check short binary sections/segments for single-byte XOR or known-prefix repeating XOR flags."""
    if not blob or len(blob) > 131_072:
        return []
    findings: list[Finding] = []
    seen_flags: set[str] = set()

    # 1. Direct flag match in raw section bytes
    for fl in matcher.find_flags_bytes(blob):
        if fl not in seen_flags:
            seen_flags.add(fl)
            findings.append(
                Finding(
                    plugin="rev",
                    title=f"Flag found in {source}",
                    detail=f"`{fl}`",
                    confidence="high",
                    flag_candidate=fl,
                )
            )

    # 2. Single-byte XOR across section/segment bytes
    for key in range(1, 256):
        xored = bytes(b ^ key for b in blob)
        for fl in matcher.find_flags_bytes(xored):
            if fl not in seen_flags and _is_plausible_xored_flag(fl, strict_prefix=prefix is None):
                seen_flags.add(fl)
                findings.append(
                    Finding(
                        plugin="rev",
                        title=f"Single-byte XOR flag in {source} (key=0x{key:02x})",
                        detail=f"`{fl}`",
                        confidence="high",
                        flag_candidate=fl,
                        data={"xor_key": key},
                    )
                )
                if len(findings) >= 8:
                    return findings

    # 3. Known-prefix repeating XOR crib (e.g., CTF{, flag{, picoCTF{)
    prefixes = [prefix] if prefix else ["CTF", "flag", "FLAG", "picoCTF"]
    for pfx in prefixes:
        if not pfx:
            continue
        crib = f"{pfx}{{".encode("utf-8")
        if len(crib) < 4 or len(blob) < len(crib) + 4:
            continue
        for idx in range(0, len(blob) - len(crib)):
            slc = blob[idx : idx + len(crib)]
            if len(set(slc)) < 3:
                continue
            key_cand = bytes(slc[j] ^ crib[j] for j in range(len(crib)))
            if key_cand[: len(pfx)] == crib[: len(pfx)]:
                continue
            if not all(32 <= b <= 126 for b in key_cand):
                continue
            klen = len(crib)
            window = blob[idx : min(len(blob), idx + 96)]
            dec = bytes(b ^ key_cand[i % klen] for i, b in enumerate(window))
            for fl in matcher.find_flags_bytes(dec):
                inner = fl.split("{", 1)[1][:-1] if "{" in fl else ""
                if len(inner) < 4 or not re.fullmatch(r"[A-Za-z0-9_!?\-.]{4,96}", inner):
                    continue
                if fl not in seen_flags and _is_plausible_xored_flag(fl, strict_prefix=False):
                    seen_flags.add(fl)
                    findings.append(
                        Finding(
                            plugin="rev",
                            title=f"Repeating-XOR crib flag in {source} (key={key_cand!r})",
                            detail=f"`{fl}`",
                            confidence="high",
                            flag_candidate=fl,
                            data={"xor_key_hex": key_cand.hex()},
                        )
                    )
                    if len(findings) >= 8:
                        return findings

    # 4. On compact byte/int arrays (<= 256 bytes), test ADD/SUB and bit rotations (ROL/ROR 1..7)
    if len(blob) <= 256:
        for k in range(1, 256):
            dec_sub = bytes((b - k) & 0xFF for b in blob)
            for fl in matcher.find_flags_bytes(dec_sub):
                if fl not in seen_flags and _is_plausible_xored_flag(fl, strict_prefix=prefix is None):
                    seen_flags.add(fl)
                    findings.append(
                        Finding(
                            plugin="rev",
                            title=f"Byte-shift (-{k}/+{256-k}) flag in {source}",
                            detail=f"`{fl}`",
                            confidence="high",
                            flag_candidate=fl,
                        )
                    )
        for rot in range(1, 8):
            for label, dec_rot in (
                (f"ror({rot})", bytes(((b >> rot) | (b << (8 - rot))) & 0xFF for b in blob)),
                (f"rol({rot})", bytes(((b << rot) | (b >> (8 - rot))) & 0xFF for b in blob)),
            ):
                for fl in matcher.find_flags_bytes(dec_rot):
                    if fl not in seen_flags and _is_plausible_xored_flag(fl, strict_prefix=prefix is None):
                        seen_flags.add(fl)
                        findings.append(
                            Finding(
                                plugin="rev",
                                title=f"Bit-rotation ({label}) flag in {source}",
                                detail=f"`{fl}`",
                                confidence="high",
                                flag_candidate=fl,
                            )
                        )
    return findings


def extract_stack_strings(data: bytes, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Extract x86/x64 immediate MOV stack strings (mov byte [rbp+disp], imm8 / mov dword / movabs)."""
    if len(data) > 2_000_000:
        return []
    candidates: list[str] = []

    # Pattern A: C6 45 <disp8> <imm8> or C6 85 <disp32> <imm8>
    pos = 0
    buf = bytearray()
    while pos + 4 <= len(data):
        if data[pos] == 0xC6 and data[pos + 1] == 0x45 and 32 <= data[pos + 3] <= 126:
            buf.append(data[pos + 3])
            pos += 4
            continue
        if pos + 7 <= len(data) and data[pos] == 0xC6 and data[pos + 1] == 0x85 and 32 <= data[pos + 6] <= 126:
            buf.append(data[pos + 6])
            pos += 7
            continue
        if len(buf) >= 6:
            candidates.append(buf.decode("ascii", errors="ignore"))
        buf.clear()
        pos += 1
    if len(buf) >= 6:
        candidates.append(buf.decode("ascii", errors="ignore"))

    # Pattern B: C7 45 <disp8> <4-byte ASCII> (mov dword [rbp+disp], imm32)
    pos = 0
    buf4 = bytearray()
    while pos + 7 <= len(data):
        if data[pos] == 0xC7 and data[pos + 1] == 0x45:
            imm = data[pos + 3 : pos + 7]
            if all(32 <= b <= 126 or b == 0 for b in imm) and sum(1 for b in imm if 32 <= b <= 126) >= 3:
                buf4.extend(b for b in imm if b != 0)
                pos += 7
                continue
        if len(buf4) >= 6:
            candidates.append(buf4.decode("ascii", errors="ignore"))
        buf4.clear()
        pos += 1
    if len(buf4) >= 6:
        candidates.append(buf4.decode("ascii", errors="ignore"))

    # Pattern C: 48 B8..BF <8-byte ASCII> (x64 movabs reg, imm64)
    for m in re.finditer(rb"\x48[\xb8-\xbf]([\x20-\x7e]{6,8}\x00{0,2})", data):
        s = m.group(1).rstrip(b"\x00").decode("ascii", errors="ignore")
        if len(s) >= 6:
            candidates.append(s)

    dedup: list[str] = []
    for c in candidates:
        if c not in dedup:
            dedup.append(c)

    findings: list[Finding] = []
    joined = "\n".join(dedup)
    for fl in matcher.find_flags(joined):
        findings.append(
            Finding(
                plugin="rev",
                title="Flag reconstructed from x86/x64 stack-string immediates",
                detail=f"[{source}] `{fl}`",
                confidence="high",
                flag_candidate=fl,
            )
        )
    if dedup and not findings:
        findings.append(
            Finding(
                plugin="rev",
                title="Static x86/x64 stack-string literals extracted",
                detail=f"[{source}] {', '.join(dedup[:8])}",
                confidence="medium",
                data={"stack_strings": dedup[:20]},
            )
        )
    return findings


def extract_byte_arrays(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Decode hex/decimal byte array literals in source/disassembly and test single-byte XOR."""
    findings: list[Finding] = []
    blobs: list[bytes] = []
    for m in _HEX_ARRAY_RE.finditer(text):
        nums = [int(x.strip(), 16) for x in m.group(0).split(",")]
        if all(0 <= n <= 255 for n in nums):
            blobs.append(bytes(nums))
    for m in _DEC_ARRAY_RE.finditer(text):
        nums = [int(x.strip()) for x in m.group(0).split(",")]
        if all(0 <= n <= 255 for n in nums):
            blobs.append(bytes(nums))

    for blob in blobs[:15]:
        try:
            direct = blob.decode("utf-8", errors="strict")
            if all(32 <= ord(c) <= 126 or c in "\r\n\t" for c in direct):
                flags = matcher.find_flags(direct)
                findings.append(
                    Finding(
                        plugin="rev",
                        title="Byte-array literal decoded to ASCII",
                        detail=f"[{source}] {direct[:180]}",
                        confidence="high" if flags else "medium",
                        flag_candidate=flags[0] if flags else None,
                    )
                )
                continue
        except UnicodeDecodeError:
            pass
        findings.extend(_scan_xor_and_crib(blob, matcher, f"{source} byte-array"))
    return findings


def parse_elf_metadata(data: bytes) -> dict[str, object] | None:
    """Parse ELF32/ELF64 header, section metadata, and dynamic/symbol string entries."""
    if len(data) < 52 or not data.startswith(b"\x7fELF"):
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    endian = "<" if ei_data == 1 else ">"

    if ei_class == 1:
        if len(data) < 52:
            return None
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(
            f"{endian}HHIIIIIHHHHHH", data[16:52]
        )
        bits = 32
    else:
        if len(data) < 64:
            return None
        e_type, e_machine, _, e_entry, e_phoff, e_shoff, _, _, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(
            f"{endian}HHIQQQIHHHHHH", data[16:64]
        )
        bits = 64

    sections: list[dict[str, object]] = []
    shstrtab = b""
    if e_shoff and e_shentsize and e_shnum and e_shoff + e_shentsize * e_shnum <= len(data):
        raw_sections: list[tuple[int, int, int, int, int, int]] = []
        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            if ei_class == 1:
                sh_name, sh_type, sh_flags, _, sh_offset, sh_size, sh_link = struct.unpack(
                    f"{endian}IIIIIII", data[off : off + 28]
                )
            else:
                sh_name, sh_type, sh_flags, _, sh_offset, sh_size, sh_link = struct.unpack(
                    f"{endian}IIQQQQI", data[off : off + 44]
                )
            raw_sections.append((sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_link))
        if e_shstrndx < len(raw_sections):
            _, _, _, str_off, str_sz, _ = raw_sections[e_shstrndx]
            shstrtab = data[str_off : str_off + str_sz]

        for sh_name, sh_type, sh_flags, sh_offset, sh_size, sh_link in raw_sections:
            name_end = shstrtab.find(b"\x00", sh_name) if shstrtab and sh_name < len(shstrtab) else -1
            name = shstrtab[sh_name:name_end].decode("ascii", errors="ignore") if name_end != -1 else ""
            sections.append(
                {"name": name, "type": sh_type, "flags": sh_flags, "offset": sh_offset, "size": sh_size, "link": sh_link}
            )

    dyn_strings: list[str] = []
    for sec in sections:
        if sec["name"] in (".dynstr", ".strtab"):
            s_off = int(sec["offset"])
            s_sz = int(sec["size"])
            blob = data[s_off : s_off + min(s_sz, 262_144)]
            for item in blob.split(b"\x00"):
                txt = item.decode("ascii", errors="ignore")
                if txt and txt not in dyn_strings and len(dyn_strings) < 120:
                    dyn_strings.append(txt)

    return {
        "format": f"ELF{bits}",
        "endianness": "little" if ei_data == 1 else "big",
        "type": _ELF_TYPES.get(e_type, f"0x{e_type:x}"),
        "e_type_raw": e_type,
        "arch": _ELF_MACHINES.get(e_machine, f"0x{e_machine:x}"),
        "entry": f"0x{e_entry:x}",
        "e_phoff": e_phoff,
        "e_phentsize": e_phentsize,
        "e_phnum": e_phnum,
        "sections": [str(s["name"]) for s in sections if s["name"]],
        "section_details": sections,
        "symbols": dyn_strings,
    }


def parse_pe_metadata(data: bytes) -> dict[str, object] | None:
    """Parse PE/COFF header and section metadata (offset/size)."""
    if len(data) < 64 or not data.startswith(b"MZ"):
        return None
    e_lfanew = struct.unpack("<I", data[0x3C:0x40])[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    coff = data[e_lfanew + 4 : e_lfanew + 24]
    machine, num_sections, _, _, _, opt_size, _ = struct.unpack("<HHIIIHH", coff)
    opt_off = e_lfanew + 24
    entry_rva = 0
    pe_kind = "PE"
    if opt_off + 20 <= len(data):
        magic = struct.unpack("<H", data[opt_off : opt_off + 2])[0]
        pe_kind = "PE32+" if magic == 0x20B else "PE32"
        entry_rva = struct.unpack("<I", data[opt_off + 16 : opt_off + 20])[0]

    sec_off = opt_off + opt_size
    sections: list[str] = []
    section_details: list[dict[str, object]] = []
    for i in range(min(num_sections, 40)):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        raw_size, raw_ptr = struct.unpack("<II", data[off + 16 : off + 24])
        chars = struct.unpack("<I", data[off + 36 : off + 40])[0]
        sections.append(raw_name)
        section_details.append({"name": raw_name, "offset": raw_ptr, "size": raw_size, "characteristics": chars})

    return {
        "format": pe_kind,
        "arch": _PE_MACHINES.get(machine, f"0x{machine:x}"),
        "entry_rva": f"0x{entry_rva:x}",
        "sections": sections,
        "section_details": section_details,
    }


def parse_macho_metadata(data: bytes) -> dict[str, object] | None:
    """Parse Mach-O 32/64 header and segment/section names."""
    if len(data) < 32:
        return None
    magic = data[:4]
    if magic in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        endian = ">"
        is64 = magic == b"\xfe\xed\xfa\xcf"
    elif magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        endian = "<"
        is64 = magic == b"\xcf\xfa\xed\xfe"
    else:
        return None

    hdr_size = 32 if is64 else 28
    cputype, _, filetype, ncmds, _, _ = struct.unpack(f"{endian}IIIIII", data[4:28])
    pos = hdr_size
    sections: list[str] = []
    section_details: list[dict[str, object]] = []

    for _ in range(min(ncmds, 128)):
        if pos + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack(f"{endian}II", data[pos : pos + 8])
        if cmdsize < 8 or pos + cmdsize > len(data):
            break
        if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
            nsects = struct.unpack(f"{endian}I", data[pos + 64 : pos + 68])[0]
            spos = pos + 72
            for _ in range(min(nsects, 64)):
                if spos + 80 > pos + cmdsize:
                    break
                sectname = data[spos : spos + 16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                segname = data[spos + 16 : spos + 32].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                _, s_size, s_off = struct.unpack(f"{endian}QQI", data[spos + 32 : spos + 52])
                full = f"{segname}.{sectname}"
                sections.append(full)
                section_details.append({"name": full, "offset": s_off, "size": s_size})
                spos += 80
        pos += cmdsize

    return {
        "format": "Mach-O64" if is64 else "Mach-O32",
        "arch": _MACHO_CPUS.get(cputype, hex(cputype)),
        "filetype": filetype,
        "sections": sections,
        "section_details": section_details,
    }


def inspect_dotnet_metadata(data: bytes, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Parse .NET CLR BSJB metadata header to extract #US (UTF-16LE user strings) and #Strings."""
    idx = data.find(b"BSJB")
    if idx == -1 or idx + 20 > len(data):
        return []
    ver_len = struct.unpack("<I", data[idx + 12 : idx + 16])[0]
    stream_hdr = idx + 16 + ver_len
    if stream_hdr + 4 > len(data):
        return []
    num_streams = struct.unpack("<H", data[stream_hdr + 2 : stream_hdr + 4])[0]
    pos = stream_hdr + 4

    user_strings: list[str] = []
    ascii_strings: list[str] = []
    for _ in range(min(num_streams, 16)):
        if pos + 8 > len(data):
            break
        s_off, s_sz = struct.unpack("<II", data[pos : pos + 8])
        pos += 8
        name_end = data.find(b"\x00", pos)
        if name_end == -1:
            break
        sname = data[pos:name_end].decode("ascii", errors="ignore")
        pos = name_end + 1
        while pos % 4 != 0:
            pos += 1
        abs_off = idx + s_off
        if abs_off + s_sz > len(data):
            continue
        blob = data[abs_off : abs_off + min(s_sz, 262_144)]
        if sname == "#US":
            p = 1
            while p < len(blob):
                b0 = blob[p]
                if (b0 & 0x80) == 0:
                    slen = b0
                    p += 1
                elif (b0 & 0xC0) == 0x80 and p + 1 < len(blob):
                    slen = ((b0 & 0x3F) << 8) | blob[p + 1]
                    p += 2
                else:
                    break
                if slen <= 1 or p + slen > len(blob):
                    p += max(1, slen)
                    continue
                txt = blob[p : p + slen - 1].decode("utf-16-le", errors="ignore")
                p += slen
                if txt and len(user_strings) < 60:
                    user_strings.append(txt)
        elif sname == "#Strings":
            for item in blob.split(b"\x00"):
                txt = item.decode("utf-8", errors="ignore")
                if len(txt) >= 4 and len(ascii_strings) < 60:
                    ascii_strings.append(txt)

    findings: list[Finding] = [
        Finding(
            plugin="rev",
            title=".NET CLR metadata detected (BSJB)",
            detail=f"{source}: #US user strings={len(user_strings)}, #Strings={len(ascii_strings)}",
            confidence="info",
            data={"us_preview": user_strings[:15]},
        )
    ]
    for fl in matcher.find_flags("\n".join(user_strings + ascii_strings)):
        findings.append(
            Finding(
                plugin="rev",
                title="Flag found in .NET CLR metadata strings",
                detail=f"{source}: `{fl}`",
                confidence="high",
                flag_candidate=fl,
            )
        )
    return findings


def inspect_pyc(data: bytes, matcher: FlagMatcher, source: str, prefix: str | None = None) -> list[Finding]:
    """Parse .pyc header version and inspect marshaled code-object constants/names."""
    if len(data) < 16 or data[2:4] != b"\x0d\x0a":
        return []
    magic_num = struct.unpack("<H", data[:2])[0]
    py_ver = _PYC_MAGICS.get(magic_num, f"magic {magic_num}")
    findings: list[Finding] = []

    code_obj: types.CodeType | None = None
    for off in (16, 12, 8):
        if off < len(data):
            try:
                obj = marshal.loads(data[off:])
                if isinstance(obj, types.CodeType):
                    code_obj = obj
                    break
            except (ValueError, EOFError, TypeError):
                continue

    if code_obj is None:
        findings.append(
            Finding(
                plugin="rev",
                title=f"Python bytecode (.pyc, {py_ver})",
                detail=f"{source}: version mismatch or obfuscated marshal stream; inspect with `pycdc` / matching Python",
                confidence="info",
            )
        )
        return findings

    consts_str: list[str] = []
    byte_consts: list[bytes] = []
    int_lists: list[bytes] = []
    names: list[str] = []

    def _walk(co: types.CodeType) -> None:
        for n in co.co_names:
            if n not in names and len(names) < 80:
                names.append(n)
        for c in co.co_consts:
            if isinstance(c, types.CodeType):
                _walk(c)
            elif isinstance(c, str) and c:
                consts_str.append(c)
            elif isinstance(c, bytes) and c:
                byte_consts.append(c)
            elif isinstance(c, (tuple, list)) and len(c) >= 6 and all(isinstance(x, int) and 0 <= x <= 255 for x in c):
                int_lists.append(bytes(c))

    _walk(code_obj)

    # Inspect bytecode instructions for key operations (XOR/ADD/SUB/compare/imports)
    op_signals: list[str] = []
    try:
        for instr in dis.get_instructions(code_obj):
            if instr.opname in ("COMPARE_OP", "BINARY_OP", "BINARY_XOR", "BINARY_ADD", "BINARY_SUBTRACT", "BINARY_LSHIFT", "BINARY_RSHIFT"):
                rep = f"{instr.opname}({instr.argrepr})" if instr.argrepr else instr.opname
                if rep not in op_signals and len(op_signals) < 10:
                    op_signals.append(rep)
    except Exception:
        pass

    findings.append(
        Finding(
            plugin="rev",
            title=f"Python bytecode unpacked ({py_ver})",
            detail=f"{source}: {len(consts_str)} string consts, {len(byte_consts) + len(int_lists)} byte arrays, names={names[:10]}"
            + (f", ops={op_signals[:6]}" if op_signals else ""),
            confidence="info",
            data={"py_version": py_ver, "strings": consts_str[:25], "names": names[:30], "ops": op_signals},
        )
    )
    for fl in matcher.find_flags("\n".join(consts_str)):
        findings.append(
            Finding(
                plugin="rev",
                title="Flag found in .pyc code constants",
                detail=f"{source}: `{fl}`",
                confidence="high",
                flag_candidate=fl,
            )
        )
    for blob in byte_consts + int_lists:
        findings.extend(_scan_xor_and_crib(blob, matcher, f"{source} .pyc const", prefix=prefix))
    return findings


def inspect_pyinstaller(data: bytes, matcher: FlagMatcher, source: str, prefix: str | None = None) -> list[Finding]:
    """Unpack PyInstaller CArchive TOC and inspect bundled script code objects."""
    cookie_magic = b"MEI\x0c\x0b\x0a\x0b\x0e"
    pos = data.rfind(cookie_magic)
    if pos == -1:
        return []

    # Try PyInstaller v2.1+ cookie (88 bytes) then v2.0 cookie (24 bytes)
    pkg_len = toc_off = toc_len = pyver = 0
    if pos + 88 <= len(data):
        _, pkg_len, toc_off, toc_len, pyver = struct.unpack(">8sIIII", data[pos : pos + 24])
    elif pos + 24 <= len(data):
        _, pkg_len, toc_off, toc_len, pyver = struct.unpack(">8sIIII", data[pos : pos + 24])
    else:
        return []

    cookie_end = pos + (88 if pos + 88 <= len(data) else 24)
    pkg_start = cookie_end - pkg_len
    if pkg_start < 0 or toc_off + toc_len > pkg_len:
        return []

    abs_toc = pkg_start + toc_off
    toc_end = abs_toc + toc_len
    entries: list[str] = []
    findings: list[Finding] = []
    p = abs_toc

    while p + 18 <= toc_end:
        entry_len, dpos, dlen, ulen, cmprs, typecd = struct.unpack(">IIIIBc", data[p : p + 18])
        if entry_len < 19 or p + entry_len > toc_end:
            break
        name = data[p + 18 : p + entry_len].split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
        p += entry_len
        entries.append(f"{name}({typecd.decode('ascii', errors='replace')})")
        # 's' = entry-point Python script (marshaled code object without .pyc header)
        if typecd in (b"s", b"m", b"M") and pkg_start + dpos + dlen <= len(data):
            blob = data[pkg_start + dpos : pkg_start + dpos + dlen]
            if cmprs:
                try:
                    blob = zlib.decompress(blob)
                except zlib.error:
                    continue
            # Wrap raw marshaled code object with dummy 16-byte .pyc header if needed
            if not (len(blob) >= 16 and blob[2:4] == b"\x0d\x0a"):
                blob = struct.pack("<H", 3495) + b"\x0d\x0a" + b"\x00" * 12 + blob
            findings.extend(inspect_pyc(blob, matcher, f"{source}:{name}", prefix=prefix))

    findings.insert(
        0,
        Finding(
            plugin="rev",
            title="PyInstaller CArchive unpacked",
            detail=f"{source}: pyver={pyver}, entries={len(entries)} ({', '.join(entries[:10])})",
            confidence="medium",
            data={"entries": entries[:40]},
        ),
    )
    return findings


def inspect_lua(data: bytes, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Inspect Lua compiled bytecode (.luac) version and embedded string constants."""
    if len(data) < 12 or not data.startswith(b"\x1bLua"):
        return []
    ver_byte = data[4]
    ver = f"{ver_byte >> 4}.{ver_byte & 0xF}"
    strings = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{4,}", data[6:])]
    findings: list[Finding] = [
        Finding(
            plugin="rev",
            title=f"Lua {ver} bytecode detected",
            detail=f"{source}: {len(strings)} printable constants",
            confidence="info",
            data={"strings_preview": strings[:20]},
        )
    ]
    for fl in matcher.find_flags("\n".join(strings)):
        findings.append(Finding(plugin="rev", title="Flag found in Lua bytecode", detail=f"{source}: `{fl}`", confidence="high", flag_candidate=fl))
    return findings


def inspect_hermes(data: bytes, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Inspect React Native Hermes bytecode bundle header and string constants."""
    if len(data) < 32 or not data.startswith(b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"):
        return []
    hver = struct.unpack("<I", data[8:12])[0]
    strings = [m.group(0).decode("ascii", errors="ignore") for m in re.finditer(rb"[\x20-\x7e]{5,}", data[32:])]
    findings: list[Finding] = [
        Finding(
            plugin="rev",
            title=f"React Native Hermes bytecode (version {hver})",
            detail=f"{source}: {len(strings)} printable strings (use `hermes-dec` for full JS recovery)",
            confidence="info",
            data={"hermes_version": hver, "strings_preview": strings[:20]},
        )
    ]
    for fl in matcher.find_flags("\n".join(strings)):
        findings.append(Finding(plugin="rev", title="Flag found in Hermes bytecode", detail=f"{source}: `{fl}`", confidence="high", flag_candidate=fl))
    return findings


def inspect_godot_pck(data: bytes, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Parse Godot Engine .pck (GDPC) resource archive table and scan scripts for flags."""
    if len(data) < 20 or not data.startswith(b"GDPC"):
        return []
    fmt_ver, maj, min_v, patch = struct.unpack("<IIII", data[4:20])
    # File count sits after 16 reserved uint32s (offset 84) in GDPC v1/v2
    pos = 84
    if pos + 4 > len(data):
        return []
    file_count = struct.unpack("<I", data[pos : pos + 4])[0]
    pos += 4
    files: list[str] = []
    findings: list[Finding] = []
    for _ in range(min(file_count, 500)):
        if pos + 4 > len(data):
            break
        plen = struct.unpack("<I", data[pos : pos + 4])[0]
        pos += 4
        if plen > 512 or pos + plen + 32 > len(data):
            break
        fpath = data[pos : pos + plen].decode("utf-8", errors="ignore").rstrip("\x00")
        pos += plen
        off, sz = struct.unpack("<QQ", data[pos : pos + 16])
        pos += 32  # off(8) + sz(8) + md5(16)
        files.append(fpath)
        if fpath.endswith((".gd", ".tscn", ".tres", ".txt", ".json")) and off + sz <= len(data) and sz <= 131_072:
            for fl in matcher.find_flags_bytes(data[off : off + sz]):
                findings.append(Finding(plugin="rev", title=f"Flag in Godot asset ({fpath})", detail=f"`{fl}`", confidence="high", flag_candidate=fl))

    findings.insert(
        0,
        Finding(
            plugin="rev",
            title=f"Godot resource pack (GDPC v{fmt_ver}, engine {maj}.{min_v}.{patch})",
            detail=f"{source}: {file_count} files ({', '.join(files[:10])})",
            confidence="info",
            data={"files": files[:40]},
        ),
    )
    return findings


def inspect_java_class(data: bytes, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Parse Java .class constant pool to extract UTF-8 string constants and class/method names."""
    if len(data) < 10 or not data.startswith(b"\xca\xfe\xba\xbe"):
        return []
    minor, major, cp_count = struct.unpack(">HHH", data[4:10])
    pos = 10
    utf8_pool: list[str] = []
    idx = 1
    while idx < cp_count and pos < len(data):
        tag = data[pos]
        pos += 1
        if tag == 1:  # Utf8
            if pos + 2 > len(data):
                break
            slen = struct.unpack(">H", data[pos : pos + 2])[0]
            pos += 2
            s = data[pos : pos + slen].decode("utf-8", errors="replace")
            pos += slen
            if s:
                utf8_pool.append(s)
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            pos += 4
        elif tag in (5, 6):
            pos += 8
            idx += 1  # Long/Double occupy 2 CP slots
        elif tag in (7, 8, 16, 19, 20):
            pos += 2
        elif tag == 15:
            pos += 3
        else:
            break
        idx += 1

    jver = _JAVA_VERSIONS.get(major, f"major {major}.{minor}")
    findings: list[Finding] = [
        Finding(
            plugin="rev",
            title=f"Java .class constant pool ({jver})",
            detail=f"{source}: {len(utf8_pool)} UTF-8 constants",
            confidence="info",
            data={"utf8_preview": utf8_pool[:20]},
        )
    ]
    for fl in matcher.find_flags("\n".join(utf8_pool)):
        findings.append(
            Finding(
                plugin="rev",
                title="Flag found in Java .class constant pool",
                detail=f"{source}: `{fl}`",
                confidence="high",
                flag_candidate=fl,
            )
        )
    return findings


def inspect_wasm(data: bytes, matcher: FlagMatcher, source: str, prefix: str | None = None) -> list[Finding]:
    """Parse WebAssembly (.wasm) sections, exports, and Data segments."""
    if len(data) < 8 or not data.startswith(b"\x00asm"):
        return []
    pos = 8
    exports: list[str] = []
    data_blobs: list[bytes] = []

    while pos < len(data):
        sec_id = data[pos]
        pos += 1
        sec_len, pos = _read_uleb128(data, pos)
        sec_end = min(len(data), pos + sec_len)
        sec = data[pos:sec_end]
        pos = sec_end

        if sec_id == 7 and sec:  # Export section
            count, sp = _read_uleb128(sec, 0)
            for _ in range(min(count, 100)):
                nlen, sp = _read_uleb128(sec, sp)
                name = sec[sp : sp + nlen].decode("utf-8", errors="ignore")
                sp += nlen + 1  # kind
                _, sp = _read_uleb128(sec, sp)  # index
                if name:
                    exports.append(name)
        elif sec_id == 11 and sec:  # Data section
            data_blobs.append(sec)

    findings: list[Finding] = [
        Finding(
            plugin="rev",
            title="WebAssembly (.wasm) module metadata",
            detail=f"{source}: exports={exports[:12]}, data_sections={len(data_blobs)}",
            confidence="info",
            data={"exports": exports[:30]},
        )
    ]
    for blob in data_blobs:
        findings.extend(_scan_xor_and_crib(blob, matcher, f"{source} WASM data", prefix=prefix))
    return findings


def inspect_dex(data: bytes, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Parse Android DEX string_ids table for string literals and flag candidates."""
    if len(data) < 70 or not data.startswith(b"dex\n03"):
        return []
    str_size, str_off = struct.unpack("<II", data[56:64])
    strings: list[str] = []
    for i in range(min(str_size, 5000)):
        idx_off = str_off + i * 4
        if idx_off + 4 > len(data):
            break
        data_off = struct.unpack("<I", data[idx_off : idx_off + 4])[0]
        if data_off >= len(data):
            continue
        _, s_pos = _read_uleb128(data, data_off)
        end = data.find(b"\x00", s_pos)
        if end != -1:
            s = data[s_pos:end].decode("utf-8", errors="ignore")
            if s:
                strings.append(s)

    findings: list[Finding] = [
        Finding(
            plugin="rev",
            title="Android DEX string table parsed",
            detail=f"{source}: {str_size} total strings ({len(strings)} scanned)",
            confidence="info",
        )
    ]
    for fl in matcher.find_flags("\n".join(strings)):
        findings.append(
            Finding(
                plugin="rev",
                title="Flag found in Android DEX strings",
                detail=f"{source}: `{fl}`",
                confidence="high",
                flag_candidate=fl,
            )
        )
    return findings


def inspect_intel_hex(data: bytes, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Decode Intel HEX firmware records (:BBAAAATT...) into raw binary and scan strings/flags."""
    text = data.decode("ascii", errors="ignore")
    findings: list[Finding] = []
    chunks: dict[int, bytearray] = {}
    upper = 0
    record_count = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith(":") or len(line) < 11:
            continue
        try:
            rec = bytes.fromhex(line[1:])
        except ValueError:
            continue
        if len(rec) < 5 or rec[0] + 5 != len(rec):
            continue
        byte_count = rec[0]
        addr = (rec[1] << 8) | rec[2]
        rtype = rec[3]
        payload = rec[4 : 4 + byte_count]
        record_count += 1
        if rtype == 0x00:
            chunks.setdefault(upper + addr, bytearray()).extend(payload)
        elif rtype == 0x01:
            break
        elif rtype == 0x02 and len(payload) == 2:
            upper = ((payload[0] << 8) | payload[1]) << 4
        elif rtype == 0x04 and len(payload) == 2:
            upper = ((payload[0] << 8) | payload[1]) << 16

    if not record_count or not chunks:
        return findings

    decoded_blobs = sorted(chunks.items())
    max_end = max(off + len(buf) for off, buf in decoded_blobs)
    image = bytearray(b"\xff" * min(max_end, 1_048_576))
    for off, buf in decoded_blobs:
        if off < len(image):
            end = min(len(image), off + len(buf))
            image[off:end] = buf[: end - off]

    raw_bytes = bytes(image)
    ascii_runs = [
        m.group(0).decode("ascii", errors="ignore")
        for m in re.finditer(rb"[\x20-\x7e]{5,}", raw_bytes)
    ]
    findings.append(
        Finding(
            plugin="rev",
            title="Intel HEX firmware image decoded",
            detail=f"{source}: {record_count} records decoded ({len(raw_bytes)} bytes ROM); strings={ascii_runs[:8]}",
            confidence="info",
            artifact_path=source,
            data={"records": record_count, "rom_bytes": len(raw_bytes), "strings": ascii_runs[:20]},
        )
    )
    for fl in matcher.find_flags_bytes(raw_bytes):
        findings.append(
            Finding(
                plugin="rev",
                title="Flag found inside decoded Intel HEX firmware",
                detail=f"{source}: `{fl}`",
                confidence="high",
                flag_candidate=fl,
                artifact_path=source,
            )
        )
    return findings


def _inspect_zip_bytecode(path: Path, matcher: FlagMatcher) -> list[Finding]:
    """Inspect Android APK or Java JAR ZIP archives."""
    if not zipfile.is_zipfile(path):
        return []
    findings: list[Finding] = []
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            if "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names):
                native_libs = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
                assets = [n for n in names if n.startswith("assets/")]
                findings.append(
                    Finding(
                        plugin="rev",
                        title="Android APK package detected",
                        detail=f"{path.name}: native .so libs={native_libs[:8]}, assets={assets[:8]}",
                        confidence="info",
                        artifact_path=str(path),
                    )
                )
                for dex_name in [n for n in names if n.endswith(".dex")][:4]:
                    findings.extend(inspect_dex(zf.read(dex_name), matcher, f"{path.name}:{dex_name}"))
                for asset_name in assets[:15]:
                    ablob = zf.read(asset_name)
                    if ablob.startswith(b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"):
                        findings.extend(inspect_hermes(ablob, matcher, f"{path.name}:{asset_name}"))
                    elif len(ablob) <= 131_072:
                        for fl in matcher.find_flags_bytes(ablob):
                            findings.append(Finding(plugin="rev", title=f"Flag found in APK asset ({asset_name})", detail=f"`{fl}`", confidence="high", flag_candidate=fl))
                for so_name in native_libs[:6]:
                    so_blob = zf.read(so_name)
                    so_elf = parse_elf_metadata(so_blob)
                    if so_elf:
                        findings.append(
                            Finding(
                                plugin="rev",
                                title=f"APK native library ({so_name})",
                                detail=f"arch={so_elf['arch']}, jni_syms={[s for s in so_elf['symbols'] if 'Java_' in str(s)][:8]}",
                                confidence="info",
                            )
                        )
            elif any(n.endswith(".class") for n in names):
                for cls_name in [n for n in names if n.endswith(".class")][:25]:
                    findings.extend(inspect_java_class(zf.read(cls_name), matcher, f"{path.name}:{cls_name}"))
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
        return []
    return findings


def _inspect_native_binary(
    path: Path,
    strings_preview: list[str],
    matcher: FlagMatcher,
    prefix: str | None = None,
) -> list[Finding]:
    data = path.read_bytes()
    findings: list[Finding] = []
    sec_details: list[dict[str, object]] = []

    elf = parse_elf_metadata(data)
    if elf:
        secs = ", ".join(elf["sections"][:12])  # type: ignore[index]
        sec_details = elf["section_details"]  # type: ignore[assignment]
        findings.append(
            Finding(
                plugin="rev",
                title=f"{elf['format']} binary metadata",
                detail=(
                    f"{path.name}: arch={elf['arch']} ({elf['endianness']}-endian), "
                    f"type={elf['type']}, entry={elf['entry']}, sections=[{secs}]"
                ),
                confidence="info",
                artifact_path=str(path),
                data={k: v for k, v in elf.items() if k != "section_details"},
            )
        )
    else:
        pe = parse_pe_metadata(data)
        if pe:
            secs = ", ".join(pe["sections"][:12])  # type: ignore[index]
            sec_details = pe["section_details"]  # type: ignore[assignment]
            findings.append(
                Finding(
                    plugin="rev",
                    title=f"{pe['format']} executable metadata",
                    detail=f"{path.name}: arch={pe['arch']}, entry_rva={pe['entry_rva']}, sections=[{secs}]",
                    confidence="info",
                    artifact_path=str(path),
                    data={k: v for k, v in pe.items() if k != "section_details"},
                )
            )
        else:
            macho = parse_macho_metadata(data)
            if macho:
                secs = ", ".join(macho["sections"][:12])  # type: ignore[index]
                sec_details = macho["section_details"]  # type: ignore[assignment]
                findings.append(
                    Finding(
                        plugin="rev",
                        title=f"{macho['format']} binary metadata",
                        detail=f"{path.name}: arch={macho['arch']}, sections=[{secs}]",
                        confidence="info",
                        artifact_path=str(path),
                        data={k: v for k, v in macho.items() if k != "section_details"},
                    )
                )

    # Runtime & packer fingerprinting
    runtimes: list[str] = []
    if b"UPX!" in data or b"UPX0" in data:
        runtimes.append("UPX packed (unpack with `upx -d`)")
    if b"MEI\x0c\x0b\x0a\x0b\x0e" in data or b"PYZ\x00" in data:
        runtimes.append("PyInstaller bundle")
        findings.extend(inspect_pyinstaller(data, matcher, path.name, prefix=prefix))
    if b"Go buildinf:" in data or b".gopclntab" in data:
        runtimes.append("Go binary")
    if b"rustc/" in data or b".rustc" in data:
        runtimes.append("Rust binary")
    if runtimes:
        findings.append(
            Finding(
                plugin="rev",
                title="Runtime / packer fingerprint",
                detail=f"{path.name}: {', '.join(runtimes)}",
                confidence="medium",
                artifact_path=str(path),
            )
        )

    # Anti-debug & Go/Rust symbol highlights
    sym_source = elf.get("symbols", []) if elf else []  # type: ignore[union-attr]
    anti_dbg = [s for s in sym_source if s in ("ptrace", "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess")]
    if anti_dbg or any(tok in data for tok in (b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent")):
        found_ad = anti_dbg or [tok.decode() for tok in (b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent") if tok in data]
        findings.append(
            Finding(
                plugin="rev",
                title="Anti-debugging API references detected",
                detail=f"{path.name}: {', '.join(found_ad)}",
                confidence="medium",
                artifact_path=str(path),
            )
        )

    # Check PE overlay (data appended past end of last section)
    if sec_details and not elf:
        max_end = max((int(s["offset"]) + int(s["size"]) for s in sec_details), default=0)
        if 0 < max_end < len(data) and (len(data) - max_end) >= 16:
            overlay = data[max_end:]
            findings.append(
                Finding(
                    plugin="rev",
                    title="PE overlay data detected",
                    detail=f"{path.name}: {len(overlay)} bytes appended past last section",
                    confidence="medium",
                    artifact_path=str(path),
                )
            )
            if overlay.startswith(b"GDPC"):
                findings.extend(inspect_godot_pck(overlay, matcher, f"{path.name}:overlay"))
            elif len(overlay) <= 65_536:
                findings.extend(_scan_xor_and_crib(overlay, matcher, f"{path.name}:overlay", prefix=prefix))

    if b"BSJB" in data:
        findings.extend(inspect_dotnet_metadata(data, matcher, path.name))

    # Scan data sections (.rodata, .rdata, .data, __cstring) for direct/XORed flags
    for sec in sec_details:
        sname = str(sec["name"])
        if any(t in sname for t in (".rodata", ".rdata", ".data", "__cstring", "__const")):
            off = int(sec["offset"])
            sz = int(sec["size"])
            if 0 <= off < len(data) and 0 < sz <= 65_536:
                findings.extend(
                    _scan_xor_and_crib(data[off : off + sz], matcher, f"{path.name}:{sname}", prefix=prefix)
                )
        elif sname in (".text", "__TEXT.__text"):
            off = int(sec["offset"])
            sz = int(sec["size"])
            if 0 <= off < len(data) and 0 < sz <= 512_000:
                findings.extend(extract_stack_strings(data[off : off + sz], matcher, f"{path.name}:{sname}"))

    # Fallback stack-string scan on tiny binaries without section table
    if not sec_details and len(data) <= 262_144:
        findings.extend(extract_stack_strings(data, matcher, path.name))

    interesting = [
        s for s in strings_preview
        if any(tok in s.lower() for tok in ("flag", "correct", "wrong", "password", "key", "usage"))
    ]
    if interesting:
        findings.append(
            Finding(
                plugin="rev",
                title="Interesting static prompt/keyword strings",
                detail="; ".join(interesting[:8]),
                confidence="low",
                artifact_path=str(path),
            )
        )
    return findings


def inspect_java_checker(text: str, matcher: FlagMatcher, source: str, prefix: str | None = None) -> list[Finding]:
    """Extract static passwords from Java flag checkers (.equals, charAt, loop permutations, byte[] XOR, bit-swaps)."""
    from ctf_tool.plugins.crypto import decode_pipeline

    findings: list[Finding] = []
    candidates: list[tuple[str, str]] = []
    # Join multi-line Java string literal concatenation ("abc" + "def") & strip block comments for static regexes
    joined = re.sub(r'"\s*\+\s*"', "", text)
    no_comments = re.sub(r"/\*.*?\*/", "", joined, flags=re.DOTALL)

    for eq_m in re.finditer(r"""\b(?:password|input|flag|key|s)\s*\.equals\(\s*"([^"\r\n]{4,256})"\s*\)""", no_comments):
        candidates.append(("Java .equals()", eq_m.group(1)))

    # String literals (e.g. Base64 + URL encoding inside expected = "...") -> decode_pipeline & direct URL/B64 chain
    import base64 as _b64
    import urllib.parse as _up

    for str_m in re.finditer(r"""String\s+\w+\s*=\s*"([^"\r\n]{16,512})"\s*;""", no_comments):
        lit = str_m.group(1)
        for hit in decode_pipeline(lit, matcher, include_classical=False):
            if hit.value and hit.value != lit and all(32 <= ord(c) <= 126 for c in hit.value):
                candidates.append((f"Java string decode ({' -> '.join(hit.chain)})", hit.value))
        try:
            b_dec = _b64.b64decode(lit).decode("utf-8", errors="ignore")
            u_dec = _up.unquote(b_dec)
            if u_dec and u_dec != lit and all(32 <= ord(c) <= 126 for c in u_dec):
                candidates.append(("Java Base64 + URL-decode literal", u_dec))
        except Exception:
            pass

    char_hits = re.findall(r"""charAt\(\s*(\d+)\s*\)\s*==\s*'([^'\r\n])'""", no_comments)
    if len(char_hits) >= 6:
        idx_map = {int(idx): ch for idx, ch in char_hits}
        max_idx = max(idx_map)
        if max_idx <= 256:
            rebuilt = "".join(idx_map.get(i, "?") for i in range(max_idx + 1))
            candidates.append(("Java charAt() reconstruction", rebuilt))

    # Loop permutation inverter: `for (...) { buffer[dst] = password.charAt(src); } ... equals("target")`
    perm_target_m = re.search(r"""\.equals\(\s*"([^"\r\n]{8,128})"\s*\)""", no_comments)
    for_blocks = re.findall(
        r"for\s*\(\s*([^;]*);\s*([^;]+);\s*([^)]+)\)\s*\{\s*buffer\[([^\]]+)\]\s*=\s*password\.charAt\(\s*([^)]+)\s*\)\s*;\s*\}",
        no_comments,
    )
    if perm_target_m and for_blocks:
        target_s = perm_target_m.group(1)
        n_len = len(target_s)
        py_lines = [f"n = {n_len}", "i = 0", "buf = [-1] * n"]
        valid_perm = True
        for init_s, cond_s, step_s, dst_e, src_e in for_blocks:
            init_clean = re.sub(r"^\s*(?:int\s+)?", "", init_s).strip()
            if init_clean:
                py_lines.append(init_clean)
            py_lines.append(f"while {cond_s.strip()}:")
            py_lines.append(f"    buf[{dst_e.strip()}] = {src_e.strip()}")
            st = step_s.strip().replace("++", "+=1").replace("--", "-=1")
            if re.fullmatch(r"\+=1i|i\+=1|i\+\+", st):
                st = "i += 1"
            elif re.fullmatch(r"-=1i|i-=1|i--", st):
                st = "i -= 1"
            elif st.startswith("i+="):
                st = "i += " + st[3:]
            elif st.startswith("i-="):
                st = "i -= " + st[3:]
            py_lines.append(f"    {st}")
        if valid_perm:
            ns: dict[str, Any] = {}
            try:
                exec("\n".join(py_lines), {"__builtins__": {}}, ns)
                buf_perm = ns.get("buf", [])
                if len(buf_perm) == n_len and set(buf_perm) == set(range(n_len)):
                    out_chars = ["?"] * n_len
                    for dst_i, src_i in enumerate(buf_perm):
                        out_chars[src_i] = target_s[dst_i]
                    candidates.append(("Java loop-permutation inversion", "".join(out_chars)))
            except Exception:
                pass

    # Numeric byte[] / char[] arrays (plaintext, single-byte XOR, or switchBits bit-transposition)
    arr_re = re.compile(r"(?:byte|char)\s*\[\s*\]\s*\w+\s*=\s*(?:new\s+(?:byte|char)\s*\[\s*\]\s*)?\{([^}]{8,4096})\}", re.DOTALL)
    xor_k_m = re.search(r"\^\s*(0x[0-9a-fA-F]+|\d+)\b", no_comments)
    swaps = [(int(a), int(b)) for a, b in re.findall(r"switchBits\(\s*\w+\s*,\s*(\d+)\s*,\s*(\d+)\s*\)", no_comments)]

    for arr_m in arr_re.finditer(no_comments):
        tokens = [t.strip() for t in arr_m.group(1).split(",") if t.strip()]
        vals: list[int] = []
        ok = True
        for tok in tokens:
            if len(tok) == 3 and tok.startswith("'") and tok.endswith("'"):
                vals.append(ord(tok[1]))
            elif tok.startswith(("0x", "0X")):
                vals.append(int(tok, 16) & 0xFF)
            elif len(tok) > 1 and tok.startswith("0") and all("0" <= c <= "7" for c in tok):
                vals.append(int(tok, 8) & 0xFF)
            elif re.fullmatch(r"-?\d+", tok):
                vals.append(int(tok) & 0xFF)
            else:
                ok = False
                break
        if not ok or len(vals) < 6:
            continue
        if swaps:
            unswapped = []
            for v in vals:
                c = v
                for p1, p2 in reversed(swaps):
                    b1 = (c >> p1) & 1
                    b2 = (c >> p2) & 1
                    if b1 != b2:
                        c ^= (1 << p1) | (1 << p2)
                unswapped.append(c)
            if all(32 <= b <= 126 for b in unswapped):
                candidates.append(("Java switchBits() bit-permutation inversion", bytes(unswapped).decode("ascii")))
        if xor_k_m:
            k_val = int(xor_k_m.group(1), 0) & 0xFF
            xored = [v ^ k_val for v in vals]
            if all(32 <= b <= 126 for b in xored):
                candidates.append((f"Java byte[] XOR (0x{k_val:02x})", bytes(xored).decode("ascii")))
        if all(32 <= v <= 126 for v in vals):
            candidates.append(("Java byte[] literal array", bytes(vals).decode("ascii")))

    pfx = prefix or "picoCTF"
    for method, val in candidates:
        direct = matcher.find_flags(val)
        wrapped = val if direct else f"{pfx}{{{val}}}"
        wrapped_flags = matcher.find_flags(wrapped) if "?" not in val else []
        flag_hit = direct[0] if direct else (wrapped_flags[0] if wrapped_flags else None)
        findings.append(
            Finding(
                plugin="rev",
                title=f"Recovered password via {method}",
                detail=f"{source}: `{val}`" + (f" -> `{flag_hit}`" if flag_hit else ""),
                confidence="high" if flag_hit else "medium",
                flag_candidate=flag_hit,
                artifact_path=source,
            )
        )
    return findings


class RevPlugin(BasePlugin):
    """Static RE analyzer: ELF/PE/Mach-O, .NET, Python .pyc, Java .class/.jar, Android DEX/APK, WASM, stack-strings, and rodata XOR."""

    name = "rev"
    category = "rev"
    description = "ELF/PE/Mach-O/.NET/PYC/JVM/DEX/WASM static analyzer, stack-string decoder, byte-array & rodata XOR recovery"
    priority = 40

    def applies_to(self, ctx: ChallengeContext) -> bool:
        if ctx.text:
            return True
        return any(
            any(
                tok in a.magic_type
                for tok in ("ELF", "PE/", "Mach-O", "Python bytecode", "Java .class", "WebAssembly", "Android DEX", "Lua bytecode", "Hermes bytecode", "Godot", "Intel HEX", "ZIP")
            )
            or a.path.suffix.lower() in {".c", ".cpp", ".py", ".s", ".asm", ".java", ".apk", ".jar", ".pyc", ".wasm", ".dex", ".class", ".luac", ".pck", ".hex"}
            for a in ctx.artifacts
        )

    def run(self, ctx: ChallengeContext) -> PluginResult:
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []

        if ctx.text:
            findings.extend(extract_byte_arrays(ctx.text, matcher, "inline text"))
            findings.extend(extract_packed_int_constants(ctx.text, matcher, "inline text", prefix=ctx.flag_prefix))
            findings.extend(solve_byte_constraints(ctx.text, matcher, "inline text", prefix=ctx.flag_prefix))

        for artifact in ctx.artifacts:
            mtype = artifact.magic_type
            sfx = artifact.path.suffix.lower()
            if any(t in mtype for t in ("ELF", "PE/", "Mach-O")):
                native_findings = _inspect_native_binary(artifact.path, artifact.strings_preview, matcher, prefix=ctx.flag_prefix)
                findings.extend(native_findings)
                findings.extend(disassemble_and_recover_native(artifact.path, matcher, prefix=ctx.flag_prefix))
                if "ELF" in mtype and not any(f.flag_candidate for f in native_findings):
                    findings.extend(solve_binary_with_angr_auto(artifact.path, matcher, prefix=ctx.flag_prefix))
                findings.extend(run_ghidra_headless_optional(artifact.path))
            elif "Python bytecode" in mtype or sfx == ".pyc":
                findings.extend(inspect_pyc(artifact.path.read_bytes(), matcher, artifact.path.name, prefix=ctx.flag_prefix))
            elif "Java .class" in mtype or sfx == ".class":
                findings.extend(inspect_java_class(artifact.path.read_bytes(), matcher, artifact.path.name))
            elif "WebAssembly" in mtype or sfx == ".wasm":
                findings.extend(inspect_wasm(artifact.path.read_bytes(), matcher, artifact.path.name, prefix=ctx.flag_prefix))
            elif "Android DEX" in mtype or sfx == ".dex":
                findings.extend(inspect_dex(artifact.path.read_bytes(), matcher, artifact.path.name))
            elif "Lua bytecode" in mtype or sfx == ".luac":
                findings.extend(inspect_lua(artifact.path.read_bytes(), matcher, artifact.path.name))
            elif "Hermes bytecode" in mtype:
                findings.extend(inspect_hermes(artifact.path.read_bytes(), matcher, artifact.path.name))
            elif "Godot" in mtype or sfx == ".pck":
                findings.extend(inspect_godot_pck(artifact.path.read_bytes(), matcher, artifact.path.name))
            elif "Intel HEX" in mtype or sfx == ".hex":
                findings.extend(inspect_intel_hex(artifact.path.read_bytes(), matcher, str(artifact.path)))
            elif "ZIP" in mtype or sfx in {".apk", ".jar"}:
                findings.extend(_inspect_zip_bytecode(artifact.path, matcher))
            elif sfx in {".c", ".cpp", ".cc", ".d", ".py", ".s", ".asm", ".java", ".js", ".txt"} and artifact.size <= 512 * 1024:
                txt = artifact.path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(extract_byte_arrays(txt, matcher, artifact.path.name))
                findings.extend(extract_packed_int_constants(txt, matcher, str(artifact.path), prefix=ctx.flag_prefix))
                findings.extend(solve_byte_constraints(txt, matcher, str(artifact.path), prefix=ctx.flag_prefix))
                if sfx == ".java":
                    findings.extend(inspect_java_checker(txt, matcher, str(artifact.path), prefix=ctx.flag_prefix))
                elif sfx in {".s", ".asm"}:
                    findings.extend(solve_asm_source(txt, ctx.text or "", matcher, str(artifact.path), prefix=ctx.flag_prefix))

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
        )
