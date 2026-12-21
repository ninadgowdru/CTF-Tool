"""Rev plugin: pure-Python static ELF/PE metadata and artifact inspector."""

from __future__ import annotations

import struct
from pathlib import Path

from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin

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


def parse_elf_metadata(data: bytes) -> dict[str, object] | None:
    """Parse ELF32/ELF64 header, section names, and dynamic/symbol string entries."""
    if len(data) < 52 or not data.startswith(b"\x7fELF"):
        return None
    ei_class = data[4]  # 1=32-bit, 2=64-bit
    ei_data = data[5]   # 1=little, 2=big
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
        raw_sections: list[tuple[int, int, int, int]] = []
        for idx in range(e_shnum):
            off = e_shoff + idx * e_shentsize
            if ei_class == 1:
                sh_name, sh_type, _, _, sh_offset, sh_size = struct.unpack(
                    f"{endian}IIIIII", data[off : off + 24]
                )
            else:
                sh_name, sh_type, _, _, sh_offset, sh_size = struct.unpack(
                    f"{endian}IIQQQQ", data[off : off + 40]
                )
            raw_sections.append((sh_name, sh_type, sh_offset, sh_size))
        if e_shstrndx < len(raw_sections):
            _, _, str_off, str_sz = raw_sections[e_shstrndx]
            shstrtab = data[str_off : str_off + str_sz]

        for sh_name, sh_type, sh_offset, sh_size in raw_sections:
            name_end = shstrtab.find(b"\x00", sh_name) if shstrtab and sh_name < len(shstrtab) else -1
            name = (
                shstrtab[sh_name:name_end].decode("ascii", errors="ignore")
                if name_end != -1
                else ""
            )
            sections.append(
                {"name": name, "type": sh_type, "offset": sh_offset, "size": sh_size}
            )

    # Read .dynstr / .strtab symbol strings if available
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
        "symbols": dyn_strings,
    }


def parse_pe_metadata(data: bytes) -> dict[str, object] | None:
    """Parse basic PE/COFF header and section names."""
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
    for i in range(min(num_sections, 40)):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off : off + 8].split(b"\x00", 1)[0]
        sections.append(raw_name.decode("ascii", errors="ignore"))

    return {
        "format": pe_kind,
        "arch": _PE_MACHINES.get(machine, f"0x{machine:x}"),
        "entry_rva": f"0x{entry_rva:x}",
        "sections": sections,
    }


def _inspect_binary_file(path: Path, strings_preview: list[str]) -> list[Finding]:
    data = path.read_bytes()
    findings: list[Finding] = []

    elf = parse_elf_metadata(data)
    if elf:
        secs = ", ".join(elf["sections"][:12])  # type: ignore[index]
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
                data=elf,
            )
        )
    else:
        pe = parse_pe_metadata(data)
        if pe:
            secs = ", ".join(pe["sections"][:12])  # type: ignore[index]
            findings.append(
                Finding(
                    plugin="rev",
                    title=f"{pe['format']} executable metadata",
                    detail=(
                        f"{path.name}: arch={pe['arch']}, entry_rva={pe['entry_rva']}, "
                        f"sections=[{secs}]"
                    ),
                    confidence="info",
                    artifact_path=str(path),
                    data=pe,
                )
            )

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
    if b"UPX!" in data or b"UPX0" in data:
        findings.append(
            Finding(
                plugin="rev",
                title="UPX packer signature detected",
                detail=f"{path.name} appears packed with UPX (unpack with `upx -d` before deep reversing)",
                confidence="medium",
                artifact_path=str(path),
            )
        )
    return findings


class RevPlugin(BasePlugin):
    """Static metadata & artifact inspection for compiled binaries (ELF/PE)."""

    name = "rev"
    category = "rev"
    description = "Pure-Python ELF/PE header, section, symbol, and static keyword inspector"
    priority = 40

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return any(
            "ELF" in a.magic_type or "PE/" in a.magic_type
            for a in ctx.artifacts
        )

    def run(self, ctx: ChallengeContext) -> PluginResult:
        findings: list[Finding] = []
        for artifact in ctx.artifacts:
            if "ELF" in artifact.magic_type or "PE/" in artifact.magic_type:
                findings.extend(_inspect_binary_file(artifact.path, artifact.strings_preview))
        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
        )
