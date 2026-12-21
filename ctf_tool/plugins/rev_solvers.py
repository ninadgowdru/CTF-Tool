"""Reverse-engineering static constraint solvers: AST flag-checker solver, packed-int decoders, and optional Z3/Ghidra/angr adapters."""

from __future__ import annotations

import ast
import importlib.util
import operator
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ctf_tool.core.executor import run_python_solver_isolated
from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import Finding

_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.BitXor: operator.xor,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
    ast.Mod: operator.mod,
}


def rev_backend_capabilities() -> dict[str, bool]:
    """Report availability of optional external RE engines (Z3, Ghidra headless, angr, Capstone, pyelftools, pefile)."""
    ghidra_ok = bool(shutil.which("analyzeHeadless") or os.environ.get("GHIDRA_HOME"))
    return {
        "z3": importlib.util.find_spec("z3") is not None,
        "ghidra": ghidra_ok,
        "angr": importlib.util.find_spec("angr") is not None,
        "capstone": importlib.util.find_spec("capstone") is not None,
        "elftools": importlib.util.find_spec("elftools") is not None,
        "pefile": importlib.util.find_spec("pefile") is not None,
    }


def extract_packed_int_constants(
    text: str,
    matcher: FlagMatcher,
    source: str,
    prefix: str | None = None,
) -> list[Finding]:
    """Decode packed 32-bit/64-bit integer arrays storing 4/8 ASCII characters per element."""
    findings: list[Finding] = []
    # Matches C/Java/Python int arrays with >= 2 values: { ... } or [ ... ]
    arr_re = re.compile(
        r"(?:int|uint32_t|long|uint64_t)\s*(?:\[\s*\]|\w+\[\s*\d*\s*\])\s*\w*\s*=\s*(?:new\s+\w+\[\s*\]\s*)?[\{\[]([^\}\]]{6,4096})[\}\]]",
        re.DOTALL,
    )
    py_list_re = re.compile(
        r"\b(?:target|expected|flag|enc|data|cipher|ints|nums|magic)\s*=\s*\[([^\]\r\n]{6,2048})\]",
        re.IGNORECASE,
    )
    blobs = [m.group(1) for m in arr_re.finditer(text)] + [m.group(1) for m in py_list_re.finditer(text)]

    seen: set[str] = set()
    for body in blobs:
        tokens = [t.strip() for t in body.split(",") if t.strip()]
        if not (2 <= len(tokens) <= 128):
            continue
        vals: list[int] = []
        ok = True
        for tok in tokens:
            tok_clean = tok.rstrip("uUlL")
            if tok_clean.startswith(("0x", "0X")):
                try:
                    vals.append(int(tok_clean, 16))
                except ValueError:
                    ok = False
                    break
            elif re.fullmatch(r"\d+", tok_clean):
                vals.append(int(tok_clean))
            else:
                ok = False
                break
        if not ok or all(v < 256 for v in vals):
            continue

        width = 8 if any(v > 0xFFFFFFFF for v in vals) else 4
        mask = (1 << (width * 8)) - 1
        for endian in ("big", "little"):
            raw = b"".join((v & mask).to_bytes(width, endian) for v in vals)
            cleaned = raw.rstrip(b"\x00")
            if len(cleaned) >= 6 and all(32 <= b <= 126 for b in cleaned):
                decoded = cleaned.decode("ascii")
                if decoded in seen:
                    continue
                seen.add(decoded)
                direct = matcher.find_flags(decoded)
                pfx = prefix or "CTF"
                wrapped = decoded if direct else f"{pfx}{{{decoded}}}"
                flag_hit = direct[0] if direct else (matcher.find_flags(wrapped)[0] if matcher.find_flags(wrapped) else None)
                findings.append(
                    Finding(
                        plugin="rev",
                        title=f"Decoded packed {width * 8}-bit {endian}-endian ASCII integer array",
                        detail=f"{source}: `{decoded}`" + (f" -> `{flag_hit}`" if flag_hit else ""),
                        confidence="high" if flag_hit else "medium",
                        flag_candidate=flag_hit,
                        artifact_path=source,
                    )
                )
    return findings


def _safe_eval_expr(node: ast.AST, env: dict[int, int], var_names: set[str]) -> int | None:
    """Safely evaluate integer arithmetic AST nodes involving indexed flag variables."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return int(node.value)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        sub = _safe_eval_expr(node.operand, env, var_names)
        return -sub if sub is not None else None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Invert):
        sub = _safe_eval_expr(node.operand, env, var_names)
        return (~sub) & 0xFF if sub is not None else None
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in var_names:
        idx_node = node.slice
        if isinstance(idx_node, ast.Constant) and isinstance(idx_node.value, int):
            return env.get(int(idx_node.value))
        return None
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "ord" and len(node.args) == 1:
        sub = _safe_eval_expr(node.args[0], env, var_names)
        return sub
    if isinstance(node, ast.BinOp) and type(node.op) in _BIN_OPS:
        lv = _safe_eval_expr(node.left, env, var_names)
        rv = _safe_eval_expr(node.right, env, var_names)
        if lv is None or rv is None:
            return None
        if isinstance(node.op, ast.Mod) and rv == 0:
            return None
        if isinstance(node.op, ast.LShift) and not (0 <= rv <= 32):
            return None
        return int(_BIN_OPS[type(node.op)](lv, rv))
    return None


def _extract_subscript_indices(node: ast.AST, var_names: set[str]) -> set[int]:
    idxs: set[int] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Subscript) and isinstance(sub.value, ast.Name) and sub.value.id in var_names:
            if isinstance(sub.slice, ast.Constant) and isinstance(sub.slice.value, int):
                idxs.add(int(sub.slice.value))
    return idxs


def _solve_constraints_z3_optional(constraints_text: list[str], n_chars: int) -> str | None:
    """Use optional `z3` package in an isolated subprocess if installed."""
    if importlib.util.find_spec("z3") is None or n_chars <= 0 or n_chars > 96:
        return None
    lines = [
        "import json, z3",
        f"s = z3.Solver(); f = [z3.BitVec(f'f{{i}}', 16) for i in range({n_chars})]",
        "for ch in f: s.add(ch >= 32, ch <= 126)",
    ]
    for expr in constraints_text[:200]:
        py_expr = re.sub(r"\b(?:flag|inp|input|buf|pwd|password|key|arr|p|s|b)\[(\d+)\]", r"f[\1]", expr)
        if "f[" in py_expr:
            lines.append(f"s.add({py_expr})")
    lines.extend(
        [
            "if s.check() == z3.sat:",
            "    m = s.model()",
            "    print(''.join(chr(m[ch].as_long()) for ch in f))",
        ]
    )
    rc, out, _ = run_python_solver_isolated("\n".join(lines), timeout_s=5.0)
    ans = out.strip()
    return ans if rc == 0 and len(ans) == n_chars else None


def solve_byte_constraints(
    text: str,
    matcher: FlagMatcher,
    source: str,
    prefix: str | None = None,
) -> list[Finding]:
    """Parse and solve static bytewise arithmetic/XOR flag-checker constraints (pure-Python + optional Z3)."""
    var_names = {"flag", "inp", "input", "buf", "pwd", "password", "key", "arr", "s", "p", "b"}
    # Normalize `ord(f[0])` -> `f[0]`, C char literals `'a'` -> `97`, and `(unsigned char)` casts
    norm = re.sub(r"\bord\(\s*([A-Za-z_]\w*\[\s*\d+\s*\])\s*\)", r"\1", text)
    norm = re.sub(r"\(\s*(?:unsigned\s+char|uint8_t|uchar|char|byte|int)\s*\)", "", norm)
    norm = re.sub(r"'([^'\\])'", lambda m: str(ord(m.group(1))), norm)
    eq_candidates: list[tuple[ast.AST, ast.AST, str]] = []

    for clause in re.split(r"(?:\band\b|\bor\b|&&|\|\||;|\r?\n)", norm):
        m = re.search(r"([A-Za-z0-9_\[\]\s+\-*^&|<>()%~]+?)\s*==\s*([A-Za-z0-9_\[\]\s+\-*^&|<>()%~]+)", clause)
        if not m:
            continue
        lhs_s = re.sub(r"^\s*(?:(?:else\s+)?if|return)\b\s*", "", m.group(1)).strip()
        rhs_s = m.group(2).strip()
        # Strip matching outer wrapper parens only when unbalanced from `if (...)` / `return (...)`
        while lhs_s.startswith("(") and lhs_s.count("(") > lhs_s.count(")"):
            lhs_s = lhs_s[1:].strip()
        while rhs_s.endswith(")") and rhs_s.count(")") > rhs_s.count("("):
            rhs_s = rhs_s[:-1].strip()
        if ("[" not in lhs_s and "[" not in rhs_s) or len(lhs_s) > 120 or len(rhs_s) > 120:
            continue
        try:
            lhs = ast.parse(lhs_s, mode="eval").body
            rhs = ast.parse(rhs_s, mode="eval").body
        except SyntaxError:
            continue
        idxs = _extract_subscript_indices(lhs, var_names) | _extract_subscript_indices(rhs, var_names)
        if idxs:
            eq_candidates.append((lhs, rhs, f"{lhs_s} == {rhs_s}"))

    if len(eq_candidates) < 3:
        return []

    all_indices = sorted({i for l, r, _ in eq_candidates for i in (_extract_subscript_indices(l, var_names) | _extract_subscript_indices(r, var_names))})
    if not all_indices or max(all_indices) > 95 or max(all_indices) < 2:
        return []
    n_chars = max(all_indices) + 1

    # Try optional Z3 subprocess backend first if installed
    z3_ans = _solve_constraints_z3_optional([expr for _, _, expr in eq_candidates], n_chars)
    if z3_ans:
        direct = matcher.find_flags(z3_ans)
        pfx = prefix or "CTF"
        flag_hit = direct[0] if direct else (matcher.find_flags(f"{pfx}{{{z3_ans}}}")[0] if matcher.find_flags(f"{pfx}{{{z3_ans}}}") else None)
        return [
            Finding(
                plugin="rev",
                title="Solved flag-checker constraints via Z3",
                detail=f"{source}: `{z3_ans}`",
                confidence="high",
                flag_candidate=flag_hit,
                artifact_path=source,
            )
        ]

    # Pure-Python constraint propagation over printable ASCII domain [32..126]
    domains: dict[int, list[int]] = {i: list(range(32, 127)) for i in range(n_chars)}
    unary_eqs = []
    multi_eqs = []
    for lhs, rhs, expr_s in eq_candidates:
        idxs = _extract_subscript_indices(lhs, var_names) | _extract_subscript_indices(rhs, var_names)
        if len(idxs) == 1:
            unary_eqs.append((next(iter(idxs)), lhs, rhs, expr_s))
        elif len(idxs) <= 2:
            multi_eqs.append((sorted(idxs), lhs, rhs, expr_s))

    for idx, lhs, rhs, _ in unary_eqs:
        domains[idx] = [
            v
            for v in domains[idx]
            if _safe_eval_expr(lhs, {idx: v}, var_names) == _safe_eval_expr(rhs, {idx: v}, var_names)
            and _safe_eval_expr(lhs, {idx: v}, var_names) is not None
        ]

    # Group binary equations by variable pair so coupled 2-var equations (e.g. x+y, x-y) solve simultaneously
    pair_groups: dict[tuple[int, int], list[tuple[ast.AST, ast.AST]]] = {}
    for idxs, lhs, rhs, _ in multi_eqs:
        if len(idxs) == 2:
            pair_groups.setdefault((idxs[0], idxs[1]), []).append((lhs, rhs))

    # Arc consistency across unary + coupled pair groups
    changed = True
    iters = 0
    while changed and iters < 24:
        changed = False
        iters += 1
        for (i1, i2), eqs in pair_groups.items():
            keep1 = [
                v1
                for v1 in domains[i1]
                if any(
                    all(
                        _safe_eval_expr(lhs, {i1: v1, i2: v2}, var_names)
                        == _safe_eval_expr(rhs, {i1: v1, i2: v2}, var_names)
                        for lhs, rhs in eqs
                    )
                    for v2 in domains[i2]
                )
            ]
            keep2 = [
                v2
                for v2 in domains[i2]
                if any(
                    all(
                        _safe_eval_expr(lhs, {i1: v1, i2: v2}, var_names)
                        == _safe_eval_expr(rhs, {i1: v1, i2: v2}, var_names)
                        for lhs, rhs in eqs
                    )
                    for v1 in domains[i1]
                )
            ]
            if len(keep1) < len(domains[i1]):
                domains[i1] = keep1
                changed = True
            if len(keep2) < len(domains[i2]):
                domains[i2] = keep2
                changed = True

    if any(len(domains[i]) == 0 for i in all_indices):
        return []

    resolved_count = sum(1 for i in all_indices if len(domains[i]) == 1)
    if resolved_count < max(3, len(all_indices) // 2):
        return []

    rebuilt = "".join(chr(domains[i][0]) if i in all_indices and len(domains[i]) == 1 else "?" for i in range(n_chars))
    if "?" not in rebuilt:
        direct = matcher.find_flags(rebuilt)
        pfx = prefix or "CTF"
        flag_hit = direct[0] if direct else (matcher.find_flags(f"{pfx}{{{rebuilt}}}")[0] if matcher.find_flags(f"{pfx}{{{rebuilt}}}") else None)
    else:
        flag_hit = None
    return [
        Finding(
            plugin="rev",
            title="Solved static byte-constraint flag checker",
            detail=f"{source}: `{rebuilt}` ({resolved_count}/{len(all_indices)} indices uniquely solved)",
            confidence="high" if flag_hit else "medium",
            flag_candidate=flag_hit,
            artifact_path=source,
        )
    ]


# ---------------------------------------------------------------------------
# Optional External RE Adapters (Ghidra Headless / angr)
# ---------------------------------------------------------------------------

def run_ghidra_headless_optional(binary_path: Path, timeout_s: float = 30.0) -> list[Finding]:
    """Run optional headless Ghidra analysis when `analyzeHeadless` or `GHIDRA_HOME` is present."""
    headless = shutil.which("analyzeHeadless")
    if not headless and os.environ.get("GHIDRA_HOME"):
        cand = Path(os.environ["GHIDRA_HOME"]) / "support" / "analyzeHeadless"
        if cand.is_file():
            headless = str(cand)
    if not headless or not binary_path.is_file():
        return []
    with tempfile.TemporaryDirectory(prefix="ctf_ghidra_") as proj_dir:
        try:
            proc = subprocess.run(
                [headless, proj_dir, "ctf_proj", "-import", str(binary_path), "-deleteProject"],
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            if proc.returncode == 0:
                lines = [ln for ln in proc.stdout.splitlines() if "INFO" in ln][-5:]
                return [
                    Finding(
                        plugin="rev",
                        title="Ghidra headless static analysis completed",
                        detail=" | ".join(lines)[:240] or binary_path.name,
                        confidence="info",
                        artifact_path=str(binary_path),
                    )
                ]
        except (OSError, subprocess.SubprocessError):
            pass
    return []


# ---------------------------------------------------------------------------
# Capstone + pyelftools/pefile Disassembly & Stack-String / Comparison Solver
# ---------------------------------------------------------------------------

def disassemble_and_recover_native(
    binary_path: Path,
    matcher: FlagMatcher,
    prefix: str | None = None,
) -> list[Finding]:
    """Use pyelftools/pefile + Capstone to disassemble code sections and recover stack writes & inline compares."""
    if importlib.util.find_spec("capstone") is None or not binary_path.is_file():
        return []
    try:
        if binary_path.stat().st_size > 12 * 1024 * 1024:
            return []
        raw = binary_path.read_bytes()
    except OSError:
        return []

    import capstone

    arch = capstone.CS_ARCH_X86
    mode = capstone.CS_MODE_64
    code_bytes = b""
    base_addr = 0
    interesting_funcs: list[str] = []

    if raw[:4] == b"\x7fELF" and importlib.util.find_spec("elftools") is not None:
        import io as _io
        from elftools.elf.elffile import ELFFile

        try:
            elf = ELFFile(_io.BytesIO(raw))
            em = elf["e_machine"]
            is_64 = elf.elfclass == 64
            if em == "EM_386":
                arch, mode = capstone.CS_ARCH_X86, capstone.CS_MODE_32
            elif em == "EM_X86_64":
                arch, mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64
            elif em == "EM_ARM":
                arch, mode = capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM
            elif em == "EM_AARCH64":
                arch, mode = capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM
            elif not is_64:
                mode = capstone.CS_MODE_32

            text_sec = elf.get_section_by_name(".text")
            if text_sec is not None:
                base_addr = int(text_sec["sh_addr"])
                code_bytes = bytes(text_sec.data())[:262_144]

            for sname in (".symtab", ".dynsym"):
                symtab = elf.get_section_by_name(sname)
                if symtab is not None:
                    for sym in symtab.iter_symbols():
                        nm = sym.name or ""
                        if any(k in nm.lower() for k in ("main", "check", "verify", "win", "flag", "valid", "encode", "decrypt")):
                            if nm not in interesting_funcs and len(interesting_funcs) < 25:
                                interesting_funcs.append(nm)
        except Exception:
            code_bytes = b""
    elif raw[:2] == b"MZ" and importlib.util.find_spec("pefile") is not None:
        import pefile

        try:
            pe = pefile.PE(data=raw, fast_load=True)
            if pe.FILE_HEADER.Machine == 0x014C:
                arch, mode = capstone.CS_ARCH_X86, capstone.CS_MODE_32
            elif pe.FILE_HEADER.Machine == 0x8664:
                arch, mode = capstone.CS_ARCH_X86, capstone.CS_MODE_64
            for sec in pe.sections:
                if sec.Name.rstrip(b"\x00").startswith(b".text"):
                    base_addr = int(pe.OPTIONAL_HEADER.ImageBase + sec.VirtualAddress)
                    code_bytes = bytes(sec.get_data())[:262_144]
                    break
        except Exception:
            code_bytes = b""

    if not code_bytes:
        return []

    findings: list[Finding] = []
    if interesting_funcs:
        findings.append(
            Finding(
                plugin="rev",
                title="ELF checker/target symbols enumerated (pyelftools)",
                detail=f"{binary_path.name}: {', '.join(interesting_funcs[:15])}",
                confidence="info",
                artifact_path=str(binary_path),
                data={"symbols": interesting_funcs},
            )
        )

    md = capstone.Cs(arch, mode)
    stack_writes: dict[int, bytes] = {}
    cmp_bytes: list[int] = []
    insn_count = 0

    stack_byte_re = re.compile(r"byte ptr \[(?:rbp|rsp|ebp|esp)\s*([+-]\s*(?:0x[0-9a-f]+|\d+))\],\s*(0x[0-9a-f]+|\d+)$", re.I)
    stack_dword_re = re.compile(r"(?:dword|qword) ptr \[(?:rbp|rsp|ebp|esp)\s*([+-]\s*(?:0x[0-9a-f]+|\d+))\],\s*(0x[0-9a-f]+|\d+)$", re.I)
    cmp_re = re.compile(r"(?:al|bl|cl|dl|r\d+b|byte ptr \[[^\]]+\]),\s*(0x[0-9a-f]+|\d+)$", re.I)

    for insn in md.disasm(code_bytes, base_addr):
        insn_count += 1
        if insn_count > 35_000:
            break
        mnem = insn.mnemonic.lower()
        op = insn.op_str.strip()
        if mnem == "mov":
            m_b = stack_byte_re.search(op)
            if m_b:
                off = int(m_b.group(1).replace(" ", ""), 0)
                val = int(m_b.group(2), 0)
                if 32 <= val <= 126:
                    stack_writes[off] = bytes([val])
            else:
                m_w = stack_dword_re.search(op)
                if m_w:
                    off = int(m_w.group(1).replace(" ", ""), 0)
                    val = int(m_w.group(2), 0)
                    width = 8 if "qword" in op.lower() else 4
                    bs = val.to_bytes(width, "little", signed=False).rstrip(b"\x00")
                    if len(bs) >= 2 and all(32 <= c <= 126 for c in bs):
                        for bi, bv in enumerate(bs):
                            stack_writes[off + bi] = bytes([bv])
        elif mnem == "movabs":
            parts = op.split(",")
            if len(parts) == 2 and parts[1].strip().startswith("0x"):
                try:
                    bs = int(parts[1].strip(), 16).to_bytes(8, "little").rstrip(b"\x00")
                    if len(bs) >= 4 and all(32 <= c <= 126 for c in bs):
                        txt = bs.decode("ascii")
                        fls = matcher.find_flags(txt)
                        if fls:
                            findings.append(
                                Finding(
                                    plugin="rev",
                                    title="Capstone movabs immediate flag recovered",
                                    detail=f"{binary_path.name} @ 0x{insn.address:x}: `{txt}`",
                                    confidence="high",
                                    flag_candidate=fls[0],
                                    artifact_path=str(binary_path),
                                )
                            )
                except (ValueError, OverflowError):
                    pass
        elif mnem == "cmp":
            m_c = cmp_re.search(op)
            if m_c:
                val = int(m_c.group(1), 0)
                if 32 <= val <= 126:
                    cmp_bytes.append(val)
        elif mnem in ("ret", "retn", "leave"):
            if len(cmp_bytes) >= 8:
                cand = "".join(chr(v) for v in cmp_bytes)
                pfx = prefix or "CTF"
                direct = matcher.find_flags(cand)
                fl_hit = direct[0] if direct else (matcher.find_flags(f"{pfx}{{{cand}}}")[0] if matcher.find_flags(f"{pfx}{{{cand}}}") else None)
                if direct or any(k in cand.lower() for k in ("flag", "ctf", "key", "pass")):
                    findings.append(
                        Finding(
                            plugin="rev",
                            title="Capstone inline byte-compare sequence recovered",
                            detail=f"{binary_path.name}: `{cand[:120]}`",
                            confidence="high" if fl_hit else "medium",
                            flag_candidate=fl_hit,
                            artifact_path=str(binary_path),
                        )
                    )
            cmp_bytes.clear()

    if len(stack_writes) >= 6:
        # Join contiguous runs sorted by stack offset
        sorted_offs = sorted(stack_writes)
        runs: list[bytes] = []
        cur = bytearray()
        prev_off: int | None = None
        for o in sorted_offs:
            if prev_off is not None and o != prev_off + 1:
                if len(cur) >= 5:
                    runs.append(bytes(cur))
                cur.clear()
            cur.extend(stack_writes[o])
            prev_off = o
        if len(cur) >= 5:
            runs.append(bytes(cur))
        for r_bytes in runs:
            txt = r_bytes.decode("ascii", errors="ignore")
            fls = matcher.find_flags(txt)
            if fls or any(k in txt.lower() for k in ("flag", "ctf", "password", "secret")):
                findings.append(
                    Finding(
                        plugin="rev",
                        title="Capstone stack-offset string reconstructed",
                        detail=f"{binary_path.name}: `{txt}`",
                        confidence="high" if fls else "medium",
                        flag_candidate=fls[0] if fls else None,
                        artifact_path=str(binary_path),
                    )
                )

    if insn_count:
        findings.append(
            Finding(
                plugin="rev",
                title="Capstone native disassembly completed",
                detail=f"{binary_path.name}: disassembled {insn_count} instructions from .text",
                confidence="info",
                artifact_path=str(binary_path),
            )
        )
    return findings


def solve_binary_with_angr_auto(
    binary_path: Path,
    matcher: FlagMatcher,
    prefix: str | None = None,
    timeout_s: float = 12.0,
) -> list[Finding]:
    """Run bounded automatic angr symbolic execution in an isolated subprocess for compact crackmes."""
    if importlib.util.find_spec("angr") is None or not binary_path.is_file():
        return []
    try:
        sz = binary_path.stat().st_size
        raw_bin = binary_path.read_bytes()
    except OSError:
        return []
    if sz > 1_048_576 or raw_bin[:4] != b"\x7fELF":
        return []

    success_tokens = [b"Correct", b"correct", b"Success", b"Access granted", b"Good job", b"You win", b"Congrat", b"Valid", b"flag{", b"CTF{"]
    avoid_tokens = [b"Wrong", b"wrong", b"Incorrect", b"Nope", b"Try again", b"Invalid", b"Fail", b"Bad "]
    if not (any(t in raw_bin for t in success_tokens) and any(t in raw_bin for t in avoid_tokens)):
        return []
    pfx = prefix or ""

    script = (
        "import json, logging, sys\n"
        "logging.getLogger('angr').setLevel(logging.CRITICAL)\n"
        "logging.getLogger('cle').setLevel(logging.CRITICAL)\n"
        "logging.getLogger('pyvex').setLevel(logging.CRITICAL)\n"
        "import angr, claripy\n"
        f"p = angr.Project({str(binary_path)!r}, auto_load_libs=False)\n"
        f"pfx = {pfx!r}\n"
        "inp = claripy.BVS('stdin_flag', 40 * 8)\n"
        "arg1 = claripy.BVS('argv_flag', 40 * 8)\n"
        "st = p.factory.entry_state(args=[p.filename, arg1], stdin=inp, add_options={angr.options.LAZY_SOLVES})\n"
        "for sym_v in (inp, arg1):\n"
        "    for i in range(40):\n"
        "        b = sym_v.get_byte(i)\n"
        "        st.solver.add(claripy.Or(b == 0, b == 10, claripy.And(b >= 32, b <= 126)))\n"
        "if pfx and len(pfx) <= 12:\n"
        "    for idx, ch in enumerate(pfx + '{'):\n"
        "        st.solver.add(inp.get_byte(idx) == ord(ch))\n"
        "sm = p.factory.simulation_manager(st)\n"
        f"succ = {success_tokens!r}\n"
        f"fail = {avoid_tokens!r}\n"
        "def is_win(state):\n"
        "    out = state.posix.dumps(1)\n"
        "    return any(t in out for t in succ) and not any(t in out for t in fail)\n"
        "sm.run(n=180, until=lambda m: any(is_win(s) for s in m.active + m.deadended))\n"
        "wins = [s for s in (sm.active + sm.deadended) if is_win(s)]\n"
        "if wins:\n"
        "    s_in = wins[0].solver.eval(inp, cast_to=bytes).split(b'\\n', 1)[0].rstrip(b'\\x00')\n"
        "    s_arg = wins[0].solver.eval(arg1, cast_to=bytes).split(b'\\n', 1)[0].rstrip(b'\\x00')\n"
        "    best = s_in if len(s_in) >= len(s_arg) else s_arg\n"
        "    print(json.dumps({'stdin': best.decode('latin-1', errors='ignore'), 'stdout': wins[0].posix.dumps(1).decode('latin-1', errors='ignore')[:200]}))\n"
    )
    try:
        rc, out, _ = run_python_solver_isolated(script, timeout_s=timeout_s)
    except Exception:
        return []
    if rc != 0 or not out.strip():
        return []
    import json as _json

    try:
        data = _json.loads(out.strip().splitlines()[-1])
    except Exception:
        return []
    cand = str(data.get("stdin", "")).strip()
    if not cand:
        return []
    direct = matcher.find_flags(cand)
    wrapped = f"{prefix}{{{cand}}}" if prefix and not direct else cand
    fls = direct or matcher.find_flags(wrapped)
    return [
        Finding(
            plugin="rev",
            title="angr symbolic execution recovered winning input",
            detail=f"{binary_path.name}: stdin=`{cand}`",
            confidence="high" if fls else "medium",
            flag_candidate=fls[0] if fls else None,
            artifact_path=str(binary_path),
        )
    ]
