"""End-to-end CLI tests including custom external plugin loading."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from ctf_tool.cli import main


def test_cli_list_plugins(capsys) -> None:  # type: ignore[no-untyped-def]
    rc = main(["list-plugins"])
    assert rc == 0
    out = capsys.readouterr().out
    for name in ("crypto", "osint", "forensics", "web", "rev", "pwn", "misc"):
        assert name in out


def test_cli_decode_and_analyze_json(tmp_path: Path, capsys) -> None:  # type: ignore[no-untyped-def]
    b64 = base64.b64encode(b"CTF{cli_decode_ok}").decode()
    rc = main(["decode", b64, "--flag-prefix", "CTF"])
    assert rc == 0
    assert "CTF{cli_decode_ok}" in capsys.readouterr().out

    # Custom external plugin test
    plugin_dir = tmp_path / "ext_plugins"
    plugin_dir.mkdir()
    (plugin_dir / "demo_plugin.py").write_text(
        """
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin

class DemoPlugin(BasePlugin):
    name = "demo_ext"
    category = "misc"
    description = "Demo external plugin"

    def applies_to(self, ctx: ChallengeContext) -> bool:
        return True

    def run(self, ctx: ChallengeContext) -> PluginResult:
        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=[Finding(plugin=self.name, title="Ext", detail="ran", flag_candidate="CTF{ext_plugin_ok}")],
        )
""",
        encoding="utf-8",
    )

    sample = tmp_path / "note.txt"
    sample.write_text("hello", encoding="utf-8")
    out_json = tmp_path / "report.json"

    rc2 = main(
        [
            "analyze",
            str(sample),
            "--plugin-dir",
            str(plugin_dir),
            "--json",
            "-o",
            str(out_json),
        ]
    )
    assert rc2 == 0
    report = json.loads(capsys.readouterr().out)
    assert "CTF{ext_plugin_ok}" in report["flags_found"]
    assert out_json.is_file()
