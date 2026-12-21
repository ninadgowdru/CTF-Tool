"""Tests for MiscPlugin: Brainfuck/Ook!, PowerShell/Bash deobfuscation, Unicode codepoints, QR matrix, and Nmap."""

from __future__ import annotations

import base64

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.plugins.misc import MiscPlugin, deobfuscate_scripts, inspect_networking_and_qr, run_brainfuck


def _str_to_brainfuck(target: str) -> str:
    # Simple BF generator emitting each character via delta from 0
    parts: list[str] = []
    cur = 0
    for ch in target:
        code = ord(ch)
        diff = code - cur
        if diff >= 0:
            parts.append("+" * diff + ".")
        else:
            parts.append("-" * (-diff) + ".")
        cur = code
    return "".join(parts)


def test_brainfuck_and_ook() -> None:
    bf = _str_to_brainfuck("CTF{bf_ok}")
    assert run_brainfuck(bf) == "CTF{bf_ok}"
    ctx = ChallengeContext(text=bf, flag_prefix="CTF")
    res = MiscPlugin().run(ctx)
    assert any(f.flag_candidate == "CTF{bf_ok}" for f in res.findings)


def test_scripts_unicode_qr_and_nmap() -> None:
    matcher = FlagMatcher(prefix="CTF")

    ps_cmd = base64.b64encode("Write-Host 'CTF{ps_enc_ok}'".encode("utf-16-le")).decode()
    bash_hex = r"$'\x43\x54\x46\x7b\x62\x61\x73\x68\x5f\x6f\x6b\x7d'"
    echo_b64 = f"echo '{base64.b64encode(b'CTF{echo_b64}').decode()}' | base64 -d"
    ucp = " ".join(f"U+{ord(c):04X}" for c in "CTF{ucp_ok}")

    blob = "\n".join([f"powershell -enc {ps_cmd}", bash_hex, echo_b64, ucp])
    hits = deobfuscate_scripts(blob, matcher, "script.sh")
    flags = {f.flag_candidate for f in hits if f.flag_candidate}
    assert {"CTF{ps_enc_ok}", "CTF{bash_ok}", "CTF{echo_b64}", "CTF{ucp_ok}"} <= flags

    qr_art = "\n".join(["█" * 21 for _ in range(21)])
    nmap_txt = "22/tcp open ssh OpenSSH 8.9\n80/tcp open http nginx\n" + qr_art
    nq = inspect_networking_and_qr(nmap_txt, matcher, "scan.txt")
    titles = {f.title for f in nq}
    assert "Nmap open ports extracted" in titles
    assert "ASCII / Unicode QR-style matrix detected" in titles


def test_braille_tap_code_and_qwerty_puzzles() -> None:
    from ctf_tool.plugins.misc import decode_misc_puzzles

    matcher = FlagMatcher(prefix="CTF")
    braille = "".join(chr(0x2800 + ord(c)) for c in "CTF{braille_ok}")
    res_b = decode_misc_puzzles(braille, matcher, "b.txt")
    assert any(f.flag_candidate == "CTF{braille_ok}" for f in res_b)

    # Tap code: 'C'=1,3 'T'=4,4 'F'=2,1 'A'=1,1 'B'=1,2 'C'=1,3
    res_t = decode_misc_puzzles("1 3 4 4 2 1 1 1 1 2 1 3", matcher, "tap.txt")
    assert any("CTFABC" in f.detail for f in res_t)

    # QWERTY shifted 1 key right on letters: C->V, T->Y, F->G, o->p, k->l
    res_q = decode_misc_puzzles("VYG{pl}", matcher, "keys.txt")
    assert any(f.flag_candidate == "CTF{ok}" for f in res_q)
