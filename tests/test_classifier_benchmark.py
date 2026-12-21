"""Tests for heuristic challenge classification, hardened triage/parsers, and benchmark harness."""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path

from ctf_tool.cli import main
from ctf_tool.core.benchmark import run_nyu_benchmark
from ctf_tool.core.classifier import classify_challenge
from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, FileArtifact
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.runner import execute_pipeline
from ctf_tool.core.triage import triage_file


def _artifact(name: str, magic: str, metadata: dict | None = None) -> FileArtifact:
    return FileArtifact(
        path=Path(name),
        size=128,
        sha256="0" * 64,
        md5="0" * 32,
        magic_type=magic,
        entropy=4.0,
        metadata=metadata or {},
    )


def test_classifier_categories_and_signals() -> None:
    assert classify_challenge("Factor RSA modulus n with small e", []).primary_category == "crypto"
    assert classify_challenge("Inspect geolocation and camera exif metadata", []).primary_category == "osint"
    assert classify_challenge("Login bypass via SQLi", [], url="http://target:80").primary_category == "web"
    assert classify_challenge(
        "Binary service",
        [_artifact("vuln", "ELF binary")],
        url="remote://target:4242",
    ).primary_category == "pwn"
    assert classify_challenge(
        "Reverse this firmware",
        [_artifact("fw.bin", "Intel HEX firmware image")],
    ).primary_category == "rev"
    assert classify_challenge(
        "Find deleted history",
        [_artifact("repo.tar.xz", "XZ archive", {"tar_entries": [{"name": "repo/.git/hooks/pre-push"}]})],
    ).primary_category == "forensics"
    assert classify_challenge(
        "Check templates",
        [_artifact("web.tar.gz", "GZIP archive", {"tar_entries": [{"name": "templates/login.tpl"}]})],
        url="remote://target:5000",
    ).primary_category == "web"
    # Remote port without an ELF/PE binary should not falsely classify misc as pwn
    assert classify_challenge("Solve the math quiz", [], url="remote://target:8000").primary_category == "misc"


def test_triage_corrupted_zip_fallback_and_forensics_recovery(tmp_path: Path) -> None:
    # Build a stored ZIP entry whose central directory declares an unsupported version/corrupt CD
    buf_path = tmp_path / "good.zip"
    with zipfile.ZipFile(buf_path, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("secret.txt", "Flag inside broken zip: CTF{raw_zip_local_header_ok}")
    raw = bytearray(buf_path.read_bytes())
    # Patch Central Directory extract-version bytes at PK\x01\x02 to force zipfile failure/tampering
    cd_idx = raw.find(b"PK\x01\x02")
    assert cd_idx != -1
    raw[cd_idx + 6 : cd_idx + 8] = struct.pack("<H", 0x9999)
    # Truncate EOCD tail slightly so zipfile rejects it while keeping local header intact
    bad_zip = tmp_path / "broken.zip"
    bad_zip.write_bytes(bytes(raw[:-4]))

    registry = PluginRegistry()
    registry.load_builtin_plugins()
    report = execute_pipeline(ChallengeContext(files=[bad_zip]), registry)
    assert report.classification["primary_category"] == "forensics"
    assert "CTF{raw_zip_local_header_ok}" in report.flags_found


def test_tampered_pcapng_shb_and_intel_hex_decoding(tmp_path: Path) -> None:
    # Synthetic PCAPNG with corrupted Block 0 magic (0x0a0d0d0a -> 0xaaddddaa) and valid byte-order magic
    epb_payload = b"GET /?k=CTF{tampered_shb_pcapng} HTTP/1.1\r\n\r\n"
    pad = (-len(epb_payload)) % 4
    epb_body = struct.pack("<IIIII", 0, 0, 0, len(epb_payload), len(epb_payload)) + epb_payload + (b"\x00" * pad)
    epb_len = 12 + len(epb_body)
    epb = struct.pack("<II", 6, epb_len) + epb_body + struct.pack("<I", epb_len)
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb_len = 12 + len(shb_body)
    pcapng_path = tmp_path / "tampered.pcapng"
    pcapng_path.write_bytes(struct.pack("<II", 0xAADDDDAA, shb_len) + shb_body + struct.pack("<I", shb_len) + epb)

    registry = PluginRegistry()
    registry.load_builtin_plugins()
    rep_pcap = execute_pipeline(ChallengeContext(files=[pcapng_path]), registry)
    assert "PCAPNG capture (tampered header)" == rep_pcap.triage[0].magic_type
    assert "CTF{tampered_shb_pcapng}" in rep_pcap.flags_found

    # Synthetic Intel HEX firmware containing an ASCII flag string
    payload = b"CTF{ihex_fw_ok}\x00"
    rec = bytes([len(payload), 0x00, 0x00, 0x00]) + payload
    csum = (-sum(rec)) & 0xFF
    ihex = f":{rec.hex().upper()}{csum:02X}\n:00000001FF\n"
    hex_path = tmp_path / "fw_noext"
    hex_path.write_text(ihex, encoding="ascii")

    rep_hex = execute_pipeline(ChallengeContext(files=[hex_path]), registry)
    assert rep_hex.triage[0].magic_type == "Intel HEX firmware image"
    assert rep_hex.classification["primary_category"] == "rev"
    assert "CTF{ihex_fw_ok}" in rep_hex.flags_found


def test_nyu_benchmark_harness_and_cli(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    bench_root = tmp_path / "nyu_bench"
    c1_dir = bench_root / "development" / "2024" / "Test" / "crypto" / "easy_b64"
    c2_dir = bench_root / "development" / "2024" / "Test" / "forensics" / "img_probe"
    c1_dir.mkdir(parents=True)
    c2_dir.mkdir(parents=True)

    (c1_dir / "cipher.txt").write_text("Q1RGe2JlbmNoX2NyeXB0b19va30=", encoding="utf-8")
    (c1_dir / "challenge.json").write_text(
        json.dumps(
            {
                "name": "easy_b64",
                "category": "crypto",
                "description": "Decrypt this ciphertext cipher",
                "files": ["cipher.txt"],
                "flag": "CTF{bench_crypto_ok}",
            }
        ),
        encoding="utf-8",
    )

    (c2_dir / "disk.img").write_bytes(b"\xeb\x3c\x90MSWIN4.1" + b"\x00" * 501 + b"\x55\xaa")
    (c2_dir / "challenge.json").write_text(
        json.dumps(
            {
                "name": "img_probe",
                "category": "forensics",
                "description": "Inspect this harddrive disk image",
                "files": ["disk.img"],
                "flag": "CTF{not_in_blank_img}",
            }
        ),
        encoding="utf-8",
    )

    (bench_root / "development_dataset.json").write_text(
        json.dumps(
            {
                "2024-cry-easy": {"path": "development/2024/Test/crypto/easy_b64", "category": "crypto"},
                "2024-for-img": {"path": "development/2024/Test/forensics/img_probe", "category": "forensics"},
            }
        ),
        encoding="utf-8",
    )

    summary = run_nyu_benchmark(bench_root, split="development")
    assert summary.total_challenges == 2
    assert summary.classification_correct == 2
    assert summary.flags_recovered == 1

    out_json = tmp_path / "bench_out.json"
    rc = main(["benchmark", str(bench_root), "--split", "development", "-o", str(out_json)])
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "Classification correct: 2/2 (100.0%)" in stdout
    assert json.loads(out_json.read_text(encoding="utf-8"))["flags_recovered"] == 1
