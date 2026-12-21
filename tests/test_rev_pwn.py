"""Tests for RevPlugin and PwnPlugin using a synthetic ELF64 binary."""

from __future__ import annotations

import struct
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.triage import triage_file
from ctf_tool.plugins.pwn import PwnPlugin, check_elf_mitigations
from ctf_tool.plugins.rev import RevPlugin, parse_elf_metadata


def _build_synthetic_elf64(tmp_path: Path) -> Path:
    # Build minimal ELF64 ET_DYN (PIE) binary with PT_GNU_STACK (NX), PT_GNU_RELRO,
    # PT_DYNAMIC (DT_BIND_NOW -> Full RELRO), .shstrtab, and .dynstr
    shstrtab = b"\x00.shstrtab\x00.dynstr\x00.text\x00"
    dynstr = b"\x00__stack_chk_fail\x00gets\x00printf\x00system\x00"
    dyn_entries = struct.pack("<qQ", 24, 1) + struct.pack("<qQ", 0, 0)  # DT_BIND_NOW

    ph_off = 64
    ph_ent_size = 56
    ph_num = 3

    dyn_off = ph_off + ph_ent_size * ph_num
    shstr_off = dyn_off + len(dyn_entries)
    dynstr_off = shstr_off + len(shstrtab)
    sh_off = dynstr_off + len(dynstr)

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        3,          # ET_DYN (PIE)
        0x3E,       # x86_64
        1,          # EV_CURRENT
        0x1040,     # e_entry
        ph_off,
        sh_off,
        0,
        64,
        ph_ent_size,
        ph_num,
        64,         # e_shentsize
        4,          # e_shnum
        1,          # e_shstrndx
    )

    ph_stack = struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 0)  # RW (NX=True)
    ph_relro = struct.pack("<IIQQQQQQ", 0x6474E552, 4, 0, 0, 0, 0, 0, 0)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, 0, 0, len(dyn_entries), len(dyn_entries), 8)

    def sh64(name_idx: int, stype: int, off: int, sz: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name_idx, stype, 0, 0, off, sz, 0, 0, 1, 0)

    sh_null = sh64(0, 0, 0, 0)
    sh_shstr = sh64(1, 3, shstr_off, len(shstrtab))
    sh_dynstr = sh64(11, 3, dynstr_off, len(dynstr))
    sh_text = sh64(19, 1, 0, 0)

    blob = (
        ehdr
        + ph_stack
        + ph_relro
        + ph_dyn
        + dyn_entries
        + shstrtab
        + dynstr
        + sh_null
        + sh_shstr
        + sh_dynstr
        + sh_text
    )
    elf_path = tmp_path / "vuln"
    elf_path.write_bytes(blob)
    return elf_path


def test_rev_and_pwn_on_elf64(tmp_path: Path) -> None:
    elf_path = _build_synthetic_elf64(tmp_path)
    meta = parse_elf_metadata(elf_path.read_bytes())
    assert meta is not None
    assert meta["format"] == "ELF64"
    assert meta["arch"] == "x86_64"
    assert ".text" in meta["sections"]  # type: ignore[operator]

    mit = check_elf_mitigations(elf_path)
    assert mit is not None
    assert mit["nx"] is True
    assert mit["pie"] is True
    assert mit["relro"] == "Full"
    assert mit["canary"] is True
    assert "gets" in mit["flagged_apis"]  # type: ignore[operator]

    art, _ = triage_file(elf_path, FlagMatcher())
    ctx = ChallengeContext(files=[elf_path], artifacts=[art])
    rev_res = RevPlugin().run(ctx)
    pwn_res = PwnPlugin().run(ctx)
    assert rev_res.ran and rev_res.findings
    assert pwn_res.ran and len(pwn_res.findings) == 2
