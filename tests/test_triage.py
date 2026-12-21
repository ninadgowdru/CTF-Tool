"""Tests for universal file triage and flag matching."""

from __future__ import annotations

import zipfile
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.triage import detect_magic, shannon_entropy, triage_file


def test_magic_and_entropy(tmp_path: Path) -> None:
    p = tmp_path / "sample.bin"
    p.write_bytes(b"\x89PNG\r\n\x1a\n" + bytes(range(256)))
    matcher = FlagMatcher(prefix="CTF")
    artifact, _ = triage_file(p, matcher)
    assert artifact.magic_type == "PNG image"
    assert artifact.entropy > 7.5


def test_embedded_zip_and_comment_flag(tmp_path: Path) -> None:
    zip_path = tmp_path / "hidden.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("note.txt", "hello world")
        zf.comment = b"secret CTF{zip_comment_win}"

    carrier = tmp_path / "carrier.png"
    carrier.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32 + zip_path.read_bytes())

    matcher = FlagMatcher(prefix="CTF")
    artifact, findings = triage_file(carrier, matcher)
    assert any(sig == "ZIP" and off > 0 for off, sig in artifact.embedded_signatures)
    assert any(f.flag_candidate == "CTF{zip_comment_win}" for f in findings)


def test_zip_triage_metadata(tmp_path: Path) -> None:
    zp = tmp_path / "archive.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("flag.txt", "CTF{inside_zip_text}")
        zf.comment = b"CTF{comment_flag}"

    matcher = FlagMatcher(prefix="CTF")
    artifact, findings = triage_file(zp, matcher)
    assert detect_magic(zp.read_bytes()) == "ZIP archive"
    assert "zip_entries" in artifact.metadata
    assert any(f.flag_candidate == "CTF{comment_flag}" for f in findings)
    assert shannon_entropy(b"AAAA") == 0.0
