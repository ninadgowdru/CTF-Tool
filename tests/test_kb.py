"""Tests for the post-CTF Writeup Knowledge Base and playbook matcher."""

from __future__ import annotations

import json
from pathlib import Path

from ctf_tool.cli import main
from ctf_tool.core.kb import WriteupKB, match_playbook
from ctf_tool.core.models import FileArtifact, Finding


def test_kb_ingest_search_and_stats(tmp_path: Path) -> None:
    repo = tmp_path / "writeups"
    (repo / "MyCTF2026" / "crypto").mkdir(parents=True)
    (repo / "MyCTF2026" / "crypto" / "rsa_chall.md").write_text(
        "# Baby RSA Broadcast\n\nUsed Hastad broadcast attack with e=3 and z3/pwntools.\n",
        encoding="utf-8",
    )
    (repo / "MyCTF2026" / "forensics").mkdir(parents=True)
    (repo / "MyCTF2026" / "forensics" / "broken_png.md").write_text(
        "# Cropped PNG\n\nFixed PNG IHDR height using CRC32 and zsteg.\n",
        encoding="utf-8",
    )

    db = tmp_path / "kb.db"
    kb = WriteupKB(db)
    count = kb.ingest_directory(repo)
    assert count == 2

    st = kb.stats()
    assert st["indexed_writeups"] == 2
    assert st["by_category"]["crypto"] == 1

    hits = kb.search("Hastad broadcast")
    assert any("Baby RSA Broadcast" in h["title"] for h in hits)
    assert any(h["source"] == "curated-playbook" for h in kb.search("wiener"))


def test_playbook_matching() -> None:
    art = FileArtifact(
        path=Path("img.png"),
        size=1024,
        sha256="a" * 64,
        md5="b" * 32,
        magic_type="PNG image",
        entropy=7.1,
    )
    findings = [Finding(plugin="forensics", title="PNG IHDR CRC mismatch", detail="tampered")]
    cards = match_playbook([art], findings)
    assert any(c.id == "forensics-png-steg" for c in cards)


def test_cli_kb_commands(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    repo = tmp_path / "wu"
    repo.mkdir()
    (repo / "pcap_note.md").write_text(
        "# DNS Exfil\n\nExtracted hex DNS subdomains from pcap using tshark.\n",
        encoding="utf-8",
    )
    db = tmp_path / "cli_kb.db"
    assert main(["kb", "ingest", str(repo), "--event", "DemoCTF", "--kb-path", str(db)]) == 0
    assert "Indexed 1" in capsys.readouterr().out

    assert main(["kb", "search", "DNS", "--kb-path", str(db)]) == 0
    assert "DNS Exfil" in capsys.readouterr().out

    assert main(["kb", "stats", "--kb-path", str(db)]) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["indexed_writeups"] == 1
