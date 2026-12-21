"""Tests for RevPlugin and PwnPlugin using a synthetic ELF64 binary."""

from __future__ import annotations

import importlib.util
import marshal
import struct
import zipfile
import zlib
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.triage import triage_file
from ctf_tool.plugins.pwn import (
    PwnPlugin,
    audit_c_source,
    audit_sandbox_config,
    check_elf_mitigations,
    check_pe_mitigations,
)
from ctf_tool.plugins.rev import (
    RevPlugin,
    extract_byte_arrays,
    extract_stack_strings,
    inspect_dex,
    inspect_dotnet_metadata,
    inspect_godot_pck,
    inspect_hermes,
    inspect_java_class,
    inspect_lua,
    inspect_pyc,
    inspect_pyinstaller,
    inspect_wasm,
    parse_elf_metadata,
    parse_macho_metadata,
)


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
    assert pwn_res.ran and len(pwn_res.findings) >= 2


def test_rev_pyc_java_wasm_dex_apk_and_dotnet(tmp_path: Path) -> None:
    matcher = FlagMatcher(prefix="CTF")

    # 1. Python .pyc with direct string constant & XORed bytes constant
    code = compile("s = 'CTF{pyc_direct}'; x = bytes([b ^ 0x33 for b in b'pqv\\x08klx\\x7f'])", "<chall>", "exec")
    # Also test XORed byte const directly
    xor_const = bytes(b ^ 0x2A for b in b"CTF{pyc_xor_ok}")
    code2 = compile(f"secret = {xor_const!r}", "<chall2>", "exec")
    magic_hdr = importlib.util.MAGIC_NUMBER + b"\x00" * 12
    pyc1 = tmp_path / "c1.pyc"
    pyc1.write_bytes(magic_hdr + marshal.dumps(code))
    pyc2 = tmp_path / "c2.pyc"
    pyc2.write_bytes(magic_hdr + marshal.dumps(code2))
    assert any(f.flag_candidate == "CTF{pyc_direct}" for f in inspect_pyc(pyc1.read_bytes(), matcher, "c1.pyc"))
    assert any(f.flag_candidate == "CTF{pyc_xor_ok}" for f in inspect_pyc(pyc2.read_bytes(), matcher, "c2.pyc", prefix="CTF"))

    # 2. Java .class constant pool
    flag_utf8 = b"CTF{java_cp_win}"
    cp = b"\x01" + struct.pack(">H", len(flag_utf8)) + flag_utf8
    cls_bytes = b"\xca\xfe\xba\xbe\x00\x00\x00\x3d" + struct.pack(">H", 2) + cp
    assert any(f.flag_candidate == "CTF{java_cp_win}" for f in inspect_java_class(cls_bytes, matcher, "Main.class"))

    # 3. WebAssembly .wasm with Export + XORed Data segment
    exp_name = b"check_flag"
    exp_sec_body = bytes([1, len(exp_name)]) + exp_name + b"\x00\x00"
    data_payload = bytes(b ^ 0x55 for b in b"CTF{wasm_xor_ok}")
    wasm = (
        b"\x00asm\x01\x00\x00\x00"
        + bytes([7, len(exp_sec_body)]) + exp_sec_body
        + bytes([11, len(data_payload)]) + data_payload
    )
    wasm_hits = inspect_wasm(wasm, matcher, "chall.wasm", prefix="CTF")
    assert any(f.flag_candidate == "CTF{wasm_xor_ok}" for f in wasm_hits)

    # 4. Android DEX + APK ZIP
    dex_str = b"CTF{android_dex_ok}"
    # Header (112 bytes), string_ids at 112 (1 entry -> offset 116), data at 116 (uleb128 len + str + \x00)
    dex = bytearray(b"dex\n035\x00" + b"\x00" * 104)
    struct.pack_into("<II", dex, 56, 1, 112)
    dex += struct.pack("<I", 116)
    dex += bytes([len(dex_str)]) + dex_str + b"\x00"
    assert any(f.flag_candidate == "CTF{android_dex_ok}" for f in inspect_dex(bytes(dex), matcher, "classes.dex"))

    apk_p = tmp_path / "app.apk"
    with zipfile.ZipFile(apk_p, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest/>")
        zf.writestr("classes.dex", bytes(dex))
        zf.writestr("lib/arm64-v8a/libcheck.so", b"\x7fELF")
    art, _ = triage_file(apk_p, matcher)
    apk_res = RevPlugin().run(ChallengeContext(files=[apk_p], artifacts=[art], flag_prefix="CTF"))
    assert any(f.flag_candidate == "CTF{android_dex_ok}" for f in apk_res.findings)

    # 5. .NET BSJB #US UTF-16LE user string
    u16 = "CTF{dotnet_us_win}".encode("utf-16-le") + b"\x00"
    us_blob = b"\x00" + bytes([len(u16)]) + u16
    # BSJB header: sig(4)+ver(4)+res(4)+verlen(4)+verstr(4)+flags(2)+streams(2)+stream_hdr(off(4)+sz(4)+"#US\x00")
    ver_str = b"v4.0"
    stream_hdr = struct.pack("<HH", 0, 1) + struct.pack("<II", 40, len(us_blob)) + b"#US\x00"
    bsjb = b"BSJB\x01\x00\x01\x00\x00\x00\x00\x00" + struct.pack("<I", len(ver_str)) + ver_str + stream_hdr
    bsjb += b"\x00" * (40 - len(bsjb)) + us_blob
    assert any(f.flag_candidate == "CTF{dotnet_us_win}" for f in inspect_dotnet_metadata(bsjb, matcher, "app.exe"))


def test_rev_macho_stack_strings_and_byte_arrays(tmp_path: Path) -> None:
    matcher = FlagMatcher(prefix="CTF")

    # 1. Mach-O 64-bit header + LC_SEGMENT_64
    sect = b"__cstring".ljust(16, b"\x00") + b"__TEXT".ljust(16, b"\x00") + struct.pack("<QQI", 0, 10, 0) + b"\x00" * 60
    seg_cmd = struct.pack("<II", 0x19, 72 + 80) + b"\x00" * 56 + struct.pack("<I", 1) + b"\x00" * 4 + sect[:80]
    macho = struct.pack("<IIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(seg_cmd), 0) + b"\x00" * 4 + seg_cmd
    m_meta = parse_macho_metadata(macho)
    assert m_meta is not None and m_meta["format"] == "Mach-O64" and "__TEXT.__cstring" in m_meta["sections"]  # type: ignore[operator]

    # 2. x86/x64 stack-string immediate moves: mov byte [rbp-disp], ch
    flag = b"CTF{stack_str}"
    code_bytes = b"".join(b"\xc6\x45" + bytes([(0xF0 - i) & 0xFF, ch]) for i, ch in enumerate(flag))
    ss_hits = extract_stack_strings(code_bytes, matcher, "vuln.text")
    assert any(f.flag_candidate == "CTF{stack_str}" for f in ss_hits)

    # 3. Hex byte-array literal (XORed with 0x42)
    arr = ", ".join(hex(b ^ 0x42) for b in b"CTF{arr_xor_win}")
    ba_hits = extract_byte_arrays(f"unsigned char enc[] = {{{arr}}};", matcher, "chall.c")
    assert any(f.flag_candidate == "CTF{arr_xor_win}" for f in ba_hits)


def test_rev_pyinstaller_add_rol_lua_hermes_and_godot() -> None:
    matcher = FlagMatcher(prefix="CTF")

    # 1. PyInstaller CArchive unpacking
    co = compile("flag = 'CTF{pyinst_carchive_ok}'", "<chall>", "exec")
    comp_script = zlib.compress(marshal.dumps(co))
    name_b = b"chall\x00"
    entry_len = 18 + len(name_b)
    toc_entry = struct.pack(">IIIIBc", entry_len, 0, len(comp_script), len(marshal.dumps(co)), 1, b"s") + name_b
    toc_off = len(comp_script)
    toc_len = len(toc_entry)
    pkg_len = toc_off + toc_len + 88
    cookie = struct.pack(">8sIIII", b"MEI\x0c\x0b\x0a\x0b\x0e", pkg_len, toc_off, toc_len, 311) + b"\x00" * 64
    pyinst_blob = b"MZ" + b"\x00" * 62 + comp_script + toc_entry + cookie
    pi_hits = inspect_pyinstaller(pyinst_blob, matcher, "chall.exe", prefix="CTF")
    assert any(f.flag_candidate == "CTF{pyinst_carchive_ok}" for f in pi_hits)

    # 2. Byte-shift (+13) and bit-rotation (ROL 3) byte-array recovery
    add_arr = ", ".join(str((b + 13) & 0xFF) for b in b"CTF{byte_add_13}")
    assert any(f.flag_candidate == "CTF{byte_add_13}" for f in extract_byte_arrays(f"t = [{add_arr}]", matcher, "add.py"))

    rol_arr = ", ".join(hex(((b << 3) | (b >> 5)) & 0xFF) for b in b"CTF{bit_rot_3}")
    assert any(f.flag_candidate == "CTF{bit_rot_3}" for f in extract_byte_arrays(f"r = [{rol_arr}]", matcher, "rot.c"))

    # 3. Lua bytecode
    lua = b"\x1bLua\x54\x00" + b"\x00" * 6 + b"CTF{lua_54_ok}\x00"
    assert any(f.flag_candidate == "CTF{lua_54_ok}" for f in inspect_lua(lua, matcher, "chall.luac"))

    # 4. Hermes bytecode
    hermes = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + struct.pack("<I", 94) + b"\x00" * 20 + b"CTF{hermes_ok}\x00"
    assert any(f.flag_candidate == "CTF{hermes_ok}" for f in inspect_hermes(hermes, matcher, "index.android.bundle"))

    # 5. Godot .pck (GDPC)
    gd_script = b'extends Node\nvar f = "CTF{godot_pck_ok}"\n'
    fpath = b"res://main.gd\x00\x00\x00"  # 16 bytes
    file_data_off = 88 + 4 + len(fpath) + 32
    gdpc = (
        b"GDPC" + struct.pack("<IIII", 2, 4, 2, 0) + b"\x00" * 64
        + struct.pack("<I", 1)
        + struct.pack("<I", len(fpath)) + fpath
        + struct.pack("<QQ", file_data_off, len(gd_script)) + b"\x00" * 16
        + gd_script
    )
    assert any(f.flag_candidate == "CTF{godot_pck_ok}" for f in inspect_godot_pck(gdpc, matcher, "game.pck"))


def test_pwn_elf_cet_fortify_rpath_pe_and_c_audit(tmp_path: Path) -> None:
    # 1. ELF64 with PT_INTERP, DT_RUNPATH=/tmp/bad, DT_NEEDED=libc.so.6, __printf_chk (FORTIFY), CET (IBT+SHSTK)
    shstrtab = b"\x00.shstrtab\x00.dynstr\x00.note.gnu.property\x00"
    dynstr = b"\x00__stack_chk_fail\x00__printf_chk\x00libc.so.6\x00/tmp/bad\x00gets\x00"
    interp_bytes = b"/lib64/ld-linux-x86-64.so.2\x00"
    # Note property: namesz=4 ("GNU\x00"), descsz=12 (pr_type=0xc0000002, pr_datasz=4, feat=3 [IBT|SHSTK]), type=5
    note_prop = struct.pack("<III", 4, 12, 5) + b"GNU\x00" + struct.pack("<III", 0xC0000002, 4, 3)

    off_libc = dynstr.index(b"libc.so.6")
    off_rpath = dynstr.index(b"/tmp/bad")
    dyn_entries = (
        struct.pack("<qQ", 1, off_libc)     # DT_NEEDED
        + struct.pack("<qQ", 29, off_rpath) # DT_RUNPATH
        + struct.pack("<qQ", 24, 1)         # DT_BIND_NOW
        + struct.pack("<qQ", 0, 0)
    )

    ph_off = 64
    ph_num = 4
    interp_off = ph_off + 56 * ph_num
    dyn_off = interp_off + len(interp_bytes)
    shstr_off = dyn_off + len(dyn_entries)
    dynstr_off = shstr_off + len(shstrtab)
    note_off = dynstr_off + len(dynstr)
    sh_off = note_off + len(note_prop)

    ehdr = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 3, 0x3E, 1, 0x1000, ph_off, sh_off, 0, 64, 56, ph_num, 64, 4, 1)
    )
    ph_stack = struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 0)
    ph_relro = struct.pack("<IIQQQQQQ", 0x6474E552, 4, 0, 0, 0, 0, 0, 0)
    ph_interp = struct.pack("<IIQQQQQQ", 3, 4, interp_off, 0, 0, len(interp_bytes), len(interp_bytes), 1)
    ph_dyn = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, 0, 0, len(dyn_entries), len(dyn_entries), 8)

    def sh64(name_idx: int, stype: int, off: int, sz: int) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name_idx, stype, 0, 0, off, sz, 0, 0, 1, 0)

    blob = (
        ehdr + ph_stack + ph_relro + ph_interp + ph_dyn
        + interp_bytes + dyn_entries + shstrtab + dynstr + note_prop
        + sh64(0, 0, 0, 0)
        + sh64(1, 3, shstr_off, len(shstrtab))
        + sh64(11, 3, dynstr_off, len(dynstr))
        + sh64(19, 7, note_off, len(note_prop))
    )
    elf_p = tmp_path / "hardened"
    elf_p.write_bytes(blob)
    info = check_elf_mitigations(elf_p)
    assert info is not None
    assert info["fortify"] is True
    assert info["cet_ibt"] is True and info["cet_shstk"] is True
    assert info["interp"] == "/lib64/ld-linux-x86-64.so.2"
    assert "libc.so.6" in info["needed_libs"]
    assert "/tmp/bad" in info["runpath"]

    # 2. PE32+ DllCharacteristics (ASLR + HighEntropy + DEP + CFG) + /GS cookie
    pe = bytearray(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80))
    pe += b"\x00" * (0x80 - len(pe))
    pe += b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 0xF0, 0)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<H", opt, 0x46, 0x0040 | 0x0020 | 0x0100 | 0x4000)
    pe += opt + b"__security_cookie\x00"
    pe_p = tmp_path / "winapp.exe"
    pe_p.write_bytes(bytes(pe))
    pe_info = check_pe_mitigations(pe_p)
    assert pe_info is not None
    assert pe_info["aslr"] and pe_info["high_entropy_va"] and pe_info["dep_nx"] and pe_info["cfg"] and pe_info["gs_cookie"]

    # 3. C source security audit
    c_src = (
        "#include <stdio.h>\n"
        "int main() {\n"
        "  char buf[32];\n"
        "  gets(buf);\n"
        "  printf(buf);\n"
        "  system(buf);\n"
        "  return 0;\n"
        "}\n"
    )
    c_file = tmp_path / "chall.c"
    c_file.write_text(c_src, encoding="utf-8")
    c_findings = audit_c_source(c_src, "chall.c")
    titles = {f.title for f in c_findings}
    assert "Unbounded gets() usage" in titles
    assert "Potential non-constant format string in printf/fprintf/syslog" in titles
    assert "Shell invocation via system()/popen()" in titles

    art, _ = triage_file(c_file, FlagMatcher())
    res = PwnPlugin().run(ChallengeContext(files=[c_file], artifacts=[art]))
    assert len(res.findings) >= 3


def test_pwn_rwx_symtab_glibc_c_bounds_and_dockerfile(tmp_path: Path) -> None:
    # 1. ELF64 with RWX PT_LOAD, .symtab (win@0x401156), .comment (GCC), .dynstr (GLIBC_2.34), .init_array
    shstrtab = b"\x00.shstrtab\x00.dynstr\x00.symtab\x00.strtab\x00.comment\x00.init_array\x00"
    dynstr = b"\x00GLIBC_2.2.5\x00GLIBC_2.34\x00"
    strtab = b"\x00main\x00win\x00"
    comment = b"GCC: (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0\x00"
    init_arr = struct.pack("<Q", 0x401100)
    # 2 ELF64 symtab entries: NULL + win (st_name=6, STT_FUNC=0x12, shndx=1, addr=0x401156, size=32)
    symtab = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0) + struct.pack("<IBBHQQ", 6, 0x12, 0, 1, 0x401156, 32)

    ph_off = 64
    ph_num = 1
    shstr_off = ph_off + 56 * ph_num
    dynstr_off = shstr_off + len(shstrtab)
    strtab_off = dynstr_off + len(dynstr)
    symtab_off = strtab_off + len(strtab)
    comment_off = symtab_off + len(symtab)
    init_off = comment_off + len(comment)
    sh_off = init_off + len(init_arr)

    ehdr = (
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9
        + struct.pack("<HHIQQQIHHHHHH", 2, 0x3E, 1, 0x401000, ph_off, sh_off, 0, 64, 56, ph_num, 64, 7, 1)
    )
    # PT_LOAD (type=1) with PF_R|PF_W|PF_X (7)
    ph_rwx = struct.pack("<IIQQQQQQ", 1, 7, 0, 0x400000, 0x400000, 0x1000, 0x1000, 0x1000)

    def sh64(name_idx: int, stype: int, off: int, sz: int, link: int = 0) -> bytes:
        return struct.pack("<IIQQQQIIQQ", name_idx, stype, 0, 0, off, sz, link, 0, 1, 0)

    blob = (
        ehdr + ph_rwx
        + shstrtab + dynstr + strtab + symtab + comment + init_arr
        + sh64(0, 0, 0, 0)
        + sh64(shstrtab.index(b".shstrtab"), 3, shstr_off, len(shstrtab))
        + sh64(shstrtab.index(b".dynstr"), 3, dynstr_off, len(dynstr))
        + sh64(shstrtab.index(b".symtab"), 2, symtab_off, len(symtab), link=4)
        + sh64(shstrtab.index(b".strtab"), 3, strtab_off, len(strtab))
        + sh64(shstrtab.index(b".comment"), 1, comment_off, len(comment))
        + sh64(shstrtab.index(b".init_array"), 14, init_off, len(init_arr))
    )
    elf_p = tmp_path / "rwx_bin"
    elf_p.write_bytes(blob)
    info = check_elf_mitigations(elf_p)
    assert info is not None
    assert info["rwx_segments"] == [0]
    assert info["max_glibc"] == "2.34"
    assert "GCC:" in info["compiler_comment"]
    assert info["init_array_bytes"] == 8
    assert any(fn["name"] == "win" and fn["addr"] == "0x401156" for fn in info["defined_functions"])

    # 2. PE32+ with RWX section (.upx0)
    pe = bytearray(b"MZ" + b"\x00" * 0x3A + struct.pack("<I", 0x80))
    pe += b"\x00" * (0x80 - len(pe))
    pe += b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    sec_hdr = bytearray(40)
    sec_hdr[:6] = b".upx0\x00"
    struct.pack_into("<I", sec_hdr, 36, 0xE0000020)  # MEM_READ | MEM_WRITE | MEM_EXECUTE
    pe += opt + sec_hdr + b"KERNEL32.dll\x00"
    pe_p = tmp_path / "rwx.exe"
    pe_p.write_bytes(bytes(pe))
    pe_info = check_pe_mitigations(pe_p)
    assert pe_info is not None
    assert ".upx0" in pe_info["rwx_sections"]
    assert "KERNEL32.dll" in pe_info["dll_refs"]

    # 3. C bounds mismatch, dangling free(), atoi size, off-by-one, snprintf +=
    c_src2 = (
        "void f(char *s) {\n"
        "  char name[32];\n"
        "  read(0, name, 128);\n"
        "  char *p = malloc(atoi(s));\n"
        "  free(p);\n"
        "  for (int i = 0; i <= 32; i++) {}\n"
        "  int off = 0; off += snprintf(name, 32, \"%s\", s);\n"
        "}\n"
    )
    c_hits = audit_c_source(c_src2, "bounds.c")
    c_titles = {f.title for f in c_hits}
    assert "Buffer size mismatch (name[32] vs read 128 bytes)" in c_titles
    assert "Dangling pointer after free(p)" in c_titles
    assert "Unchecked atoi()/strtol() passed as size argument" in c_titles
    assert "Potential off-by-one loop condition (<= sizeof/count)" in c_titles
    assert "snprintf() return value accumulated without clamping" in c_titles

    # 4. Dockerfile sandbox audit
    df = "FROM ubuntu:latest\nRUN apt-get update\n# --privileged seccomp=unconfined\n"
    df_hits = audit_sandbox_config(df, "Dockerfile")
    assert len(df_hits) == 3

    # 5. Format-string non-literal check + x86_64 gadget surface density audit
    from ctf_tool.plugins.pwn import audit_binary_gadget_surface

    fmt_hits = audit_c_source("void g(char *u){ printf(u); }\n", "fmt.c")
    assert any("format-string" in f.title.lower() for f in fmt_hits)
    bin_p = tmp_path / "toy_x64.elf"
    bin_p.write_bytes(b"\x7fELF" + b"\x5f\xc3\x5e\xc3\x0f\x05" * 2)
    g_hits = audit_binary_gadget_surface(bin_p, {"arch": "x86_64", "cet_ibt": False, "cet_shstk": False})
    assert g_hits and g_hits[0].data["pop_rdi_ret"] == 2 and g_hits[0].data["syscall"] == 2
