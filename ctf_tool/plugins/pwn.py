"""Pwn plugin: static ELF hardening/mitigation checker and dangerous-API inventory."""

from __future__ import annotations

import struct
from pathlib import Path

from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin
from ctf_tool.plugins.rev import parse_elf_metadata

_PT_DYNAMIC = 2
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552
_PF_X = 0x1

_DT_FLAGS = 30
_DT_BIND_NOW = 24
_DF_BIND_NOW = 0x8

_SENSITIVE_APIS = (
    "gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "sscanf",
    "system", "execve", "popen", "printf", "memcpy", "read",
)


def check_elf_mitigations(path: Path) -> dict[str, object] | None:
    """Inspect ELF program headers and symbols for NX, PIE, RELRO, and Stack Canary."""
    data = path.read_bytes()
    meta = parse_elf_metadata(data)
    if not meta:
        return None

    ei_class = data[4]
    endian = "<" if data[5] == 1 else ">"
    e_phoff = int(meta["e_phoff"])
    e_phentsize = int(meta["e_phentsize"])
    e_phnum = int(meta["e_phnum"])

    nx = False
    relro = "None"
    has_gnu_relro = False
    dyn_offset = 0
    dyn_size = 0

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

    if has_gnu_relro:
        relro = "Partial"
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
                    relro = "Full"
                    break

    pie = meta["e_type_raw"] == 3  # ET_DYN
    symbols = set(meta["symbols"])  # type: ignore[arg-type]
    canary = "__stack_chk_fail" in symbols
    flagged_apis = [api for api in _SENSITIVE_APIS if api in symbols]

    return {
        "arch": meta["arch"],
        "format": meta["format"],
        "nx": nx,
        "pie": pie,
        "relro": relro,
        "canary": canary,
        "flagged_apis": flagged_apis,
    }


class PwnPlugin(BasePlugin):
    """Static binary protection checksec & dangerous-API audit for ELF binaries."""

    name = "pwn"
    category = "pwn"
    description = "Static ELF mitigation checker (NX/PIE/RELRO/Canary) and sensitive API inventory"
    priority = 45

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return any("ELF" in a.magic_type for a in ctx.artifacts)

    def run(self, ctx: ChallengeContext) -> PluginResult:
        findings: list[Finding] = []
        for artifact in ctx.artifacts:
            if "ELF" not in artifact.magic_type:
                continue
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
                        f"Canary={info['canary']}"
                    ),
                    confidence="info",
                    artifact_path=str(artifact.path),
                    data=info,
                )
            )
            apis = info["flagged_apis"]
            if apis:
                findings.append(
                    Finding(
                        plugin=self.name,
                        title="Sensitive/legacy C library symbols imported",
                        detail=f"{artifact.path.name} imports: {', '.join(apis)}",  # type: ignore[arg-type]
                        confidence="low",
                        artifact_path=str(artifact.path),
                        data={"apis": apis},
                    )
                )

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
        )
