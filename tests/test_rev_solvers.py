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
    caps = rev_backend_capabilities()
    assert set(caps.keys()) == {"z3", "ghidra", "angr"}
    assert all(isinstance(v, bool) for v in caps.values())
