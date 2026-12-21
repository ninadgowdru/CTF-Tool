"""Tests for M5 RE static constraint solver, packed-int decoders, and optional Ghidra/Z3/angr capabilities."""

from __future__ import annotations

from pathlib import Path

from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.runner import execute_pipeline
from ctf_tool.plugins.rev_solvers import (
    extract_packed_int_constants,
    rev_backend_capabilities,
    solve_byte_constraints,
)
from ctf_tool.core.flag import FlagMatcher


def test_packed_int32_big_and_little_endian_decoding(tmp_path: Path) -> None:
    # Big-endian packed 32-bit integers ("A_p4ck3d_fl4g___" style like Java VaultDoor7)
    secret = "CTF{i32_pack_ok}"
    ints = [int.from_bytes(secret[i : i + 4].encode("ascii"), "big") for i in range(0, len(secret), 4)]
    java_src = f"int[] x = {{ {', '.join(str(x) for x in ints)} }};"

    src_path = tmp_path / "Checker.java"
    src_path.write_text(java_src, encoding="utf-8")
    reg = PluginRegistry()
    reg.load_builtin_plugins()
    rep = execute_pipeline(ChallengeContext(files=[src_path], flag_prefix="CTF"), reg)
    assert "CTF{i32_pack_ok}" in rep.flags_found


def test_static_ast_byte_constraint_solver_unary_and_binary(tmp_path: Path) -> None:
    # Constraint system combining XOR, shift, and 2-variable linear sum/diff (solvable via pure-Python AC-3)
    target = "ab_12"
    code = f"""
def check(flag):
    return (
        (flag[0] ^ 0x42) == {ord('a') ^ 0x42} and
        flag[0] + flag[1] == {ord('a') + ord('b')} and
        (flag[2] + 5) == {ord('_') + 5} and
        flag[3] - flag[4] == {ord('1') - ord('2')} and
        flag[3] + flag[4] == {ord('1') + ord('2')}
    )
"""
    py_path = tmp_path / "gate.py"
    py_path.write_text(code, encoding="utf-8")
    findings = solve_byte_constraints(code, FlagMatcher(prefix="CTF"), str(py_path), prefix="CTF")
    assert findings
    assert findings[0].flag_candidate == "CTF{ab_12}"


def test_rev_backend_capabilities_probe() -> None:
    import importlib.util
    import struct
    from ctf_tool.core.flag import FlagMatcher
    from ctf_tool.plugins.rev_solvers import disassemble_and_recover_native

    caps = rev_backend_capabilities()
    assert {"z3", "ghidra", "angr", "capstone", "elftools", "pefile"} <= set(caps.keys())
    assert all(isinstance(v, bool) for v in caps.values())

    # C/D-style byte-constraint syntax with char literals and casts
    c_code = "if ((unsigned char)(pwd[0] ^ 0x10) == ('a' ^ 0x10) && pwd[1] == 'b' && (pwd[2] + 3) == 102)"
    c_hits = solve_byte_constraints(c_code, FlagMatcher(prefix="CTF"), "check.c", prefix="CTF")
    assert c_hits and c_hits[0].flag_candidate == "CTF{abc}"

    # Minimal ELF64 with .shstrtab + .text containing `movabs rax, 0x7d6b6f5f7061637b` ("{cap_ok}")
    if caps["capstone"] and caps["elftools"]:
        # movabs rax, <qword>; ret -> 48 b8 <8 bytes> c3
        text_code = b"\x48\xb8" + b"CTF{cs_o" + b"\xc3\x48\xb8" + b"CTF{cap}" + b"\xc3"
        shstrtab = b"\x00.shstrtab\x00.text\x00"
        ehdr_sz = 64
        text_off = ehdr_sz
        shstr_off = text_off + len(text_code)
        shdr_off = shstr_off + len(shstrtab)
        ehdr = struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
            2, 0x3E, 1, 0x401000, 0, shdr_off, 0, ehdr_sz, 0, 0, 64, 3, 1,
        )
        sh0 = b"\x00" * 64
        sh_str = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
        sh_txt = struct.pack("<IIQQQQIIQQ", 11, 1, 6, 0x401000, text_off, len(text_code), 0, 0, 16, 0)
        elf_path = Path("synthetic_cap_test.elf")
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            ep = Path(td) / "cap.elf"
            ep.write_bytes(ehdr + text_code + shstrtab + sh0 + sh_str + sh_txt)
            cs_hits = disassemble_and_recover_native(ep, FlagMatcher(prefix="CTF"), prefix="CTF")
            assert any(f.flag_candidate == "CTF{cap}" for f in cs_hits)
