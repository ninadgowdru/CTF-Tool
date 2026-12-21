"""Tests for M2 StrategyPlanner, IsolatedExecutor, iterative archive peeling, flag verification, and LLM hook."""

from __future__ import annotations

import base64
import lzma
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from ctf_tool.core.classifier import classify_challenge
from ctf_tool.core.executor import (
    extract_safe_intermediate_artifacts,
    run_python_solver_isolated,
    verify_flag_candidate,
)
from ctf_tool.core.llm import DisabledLLMProvider, LLMProvider, build_llm_provider
from ctf_tool.core.models import ChallengeContext, FileArtifact, Finding
from ctf_tool.core.planner import plan_strategy
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.runner import execute_pipeline


def test_strategy_planner_ranks_primary_hypothesis_first() -> None:
    registry = PluginRegistry()
    registry.load_builtin_plugins()
    art = FileArtifact(
        path=Path("chall.pcapng"),
        size=100,
        sha256="0" * 64,
        md5="0" * 32,
        magic_type="PCAPNG capture",
        entropy=4.0,
    )
    ctx = ChallengeContext(files=[Path("chall.pcapng")], artifacts=[art])
    cls_res = classify_challenge("Analyze packet capture", [art])
    plan = plan_strategy(ctx, cls_res, registry.all())
    assert plan.primary_category == "forensics"
    assert plan.hypotheses[0].plugin_name == "forensics"


def test_iterative_archive_peeling_blocks_traversal_and_solves_nested(tmp_path: Path) -> None:
    # 1. Path traversal inside ZIP must be blocked safely
    bad_zip = tmp_path / "trav.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../../outside.txt", "blocked")
        zf.writestr("safe/encoded.txt", base64.b64encode(b"CTF{peeled_zip_layer}").decode())

    out_files, _ = extract_safe_intermediate_artifacts(
        [
            FileArtifact(
                path=bad_zip,
                size=bad_zip.stat().st_size,
                sha256="0" * 64,
                md5="0" * 32,
                magic_type="ZIP archive",
                entropy=5.0,
            )
        ],
        tmp_path / "work",
    )
    assert all("outside.txt" not in str(p) for p in out_files)
    assert any(p.name == "encoded.txt" for p in out_files)

    # 2. Compressed .xz payload gets peeled in iteration 2 of execute_pipeline
    xz_path = tmp_path / "payload.txt.xz"
    b64_payload = base64.b64encode(b"CTF{iter2_xz_decoded}").decode("ascii")
    xz_path.write_bytes(lzma.compress(b64_payload.encode("ascii")))

    reg = PluginRegistry()
    reg.load_builtin_plugins()
    report = execute_pipeline(ChallengeContext(files=[xz_path], flag_prefix="CTF"), reg)
    assert report.iterations == 2
    assert "CTF{iter2_xz_decoded}" in report.flags_found
    assert report.strategy
    assert "Verified flags:" in report.explanation


def test_flag_verification_filters_code_noise_and_caesar_decoys() -> None:
    f_noise = Finding(plugin="forensics", title="String scan", detail="x", confidence="medium")
    v_css = verify_flag_candidate("printf{bad}", None, f_noise)
    assert v_css["verified"] is False

    f_caesar = Finding(plugin="crypto", title="Decoded via caesar(-3)", detail="x", confidence="high")
    v_decoy = verify_flag_candidate("FWH{wrong}", "CTF", f_caesar)
    assert v_decoy["verified"] is False

    f_real = Finding(plugin="crypto", title="RSA decrypted (small e=3)", detail="x", confidence="high")
    v_real = verify_flag_candidate("CTF{rsa_ok}", "CTF", f_real)
    assert v_real["verified"] is True
    assert v_real["confidence_score"] >= 0.9


def test_isolated_subprocess_solver_timeout_and_network_block() -> None:
    rc, out, _ = run_python_solver_isolated("print(2 + 40)", timeout_s=5.0)
    assert rc == 0 and out.strip() == "42"

    rc_net, _, err_net = run_python_solver_isolated(
        "import socket; socket.socket()", timeout_s=5.0, allow_network=False
    )
    assert rc_net != 0 and "Network disabled" in err_net

    with pytest.raises(subprocess.TimeoutExpired):
        run_python_solver_isolated("while True: pass", timeout_s=0.3)


def test_optional_llm_provider_interface_and_blind_guard() -> None:
    assert isinstance(build_llm_provider("none"), DisabledLLMProvider)
    assert not build_llm_provider("openai", api_key="k", allow_network=False).is_enabled()

    class MockLLM(LLMProvider):
        name = "mock"
        calls = 0

        def is_enabled(self) -> bool:
            return True

        def suggest_hypotheses(self, challenge_summary: dict) -> list[str]:
            self.calls += 1
            return ["Check nested base64"]

        def explain_trace(self, report_summary: dict) -> str:
            self.calls += 1
            return "Solved cleanly"

    mock = MockLLM()
    reg = PluginRegistry()
    reg.load_builtin_plugins()

    # Blind benchmark mode must suppress optional LLM calls
    execute_pipeline(ChallengeContext(text="hello", extra={"benchmark_blind": True}), reg, llm_provider=mock)
    assert mock.calls == 0

    rep = execute_pipeline(ChallengeContext(text="hello"), reg, llm_provider=mock)
    assert mock.calls == 2
    assert any(h["plugin_name"] == "llm_advisory" for h in rep.strategy)
    assert "LLM summary: Solved cleanly" in rep.explanation


def test_malformed_zip_peeling_code_noise_and_post_peel_classification(tmp_path: Path) -> None:
    import base64
    import io
    import tarfile
    import zipfile

    # 1. Malformed ZIP (truncated central directory) still peels inner file for iteration 2
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("secret.txt", base64.b64encode(b"flag{malformed_zip_peeled_ok}").decode())
    valid_zip = buf.getvalue()
    eocd_idx = valid_zip.rfind(b"PK\x05\x06")
    broken_zip = tmp_path / "evidence.zip"
    broken_zip.write_bytes(valid_zip[: eocd_idx - 10] + b"\x00" * 10)

    reg = PluginRegistry()
    reg.load_builtin_plugins()
    from ctf_tool.core.flag import FlagMatcher
    from ctf_tool.core.triage import triage_file

    z_art, _ = triage_file(broken_zip, FlagMatcher())
    rep = execute_pipeline(ChallengeContext(text="broken archive", artifacts=[z_art]), reg)
    assert any(v["flag"] == "flag{malformed_zip_peeled_ok}" and v["verified"] for v in rep.verified_flags)

    # 2. Code noise & ROT47 punctuation rejections + misc QWERTY suppression when flag exists
    from ctf_tool.core.executor import verify_flag_candidate
    from ctf_tool.core.models import Finding
    from ctf_tool.plugins.misc import decode_misc_puzzles

    v_try = verify_flag_candidate('try{r.doScroll("left")}', None, Finding("regex", "t", "d", flag_candidate='try{r.doScroll("left")}'))
    assert not v_try["verified"]
    v_css = verify_flag_candidate("section{display:block}", None, Finding("regex", "t", "d", flag_candidate="section{display:block}"))
    assert not v_css["verified"]
    v_js_obj = verify_flag_candidate("in{submit:!0,change:!0}", None, Finding("regex", "t", "d", flag_candidate="in{submit:!0,change:!0}"))
    assert not v_js_obj["verified"]
    v_rot = verify_flag_candidate("6lQwxvw{xvw%0}", None, Finding("misc", "rot47 transform", "d", flag_candidate="6lQwxvw{xvw%0}"))
    assert not v_rot["verified"]
    v_xor_noise = verify_flag_candidate("xq4r{f4fqup}", None, Finding("rev", "Single-byte XOR flag (key=0x14)", "d", flag_candidate="xq4r{f4fqup}"))
    assert not v_xor_noise["verified"]
    assert decode_misc_puzzles("Pure poem with CSAW{REAL_FLAG}", FlagMatcher(), "poem.txt") == []

    # 3. Tar containing an ELF peels into iteration 2 and updates final classification to rev/pwn
    elf_file = tmp_path / "chall_bin"
    elf_file.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 64)
    tar_path = tmp_path / "dist.tar"
    with tarfile.open(tar_path, "w") as tf:
        tf.add(elf_file, arcname="chall_bin")
    t_art, _ = triage_file(tar_path, FlagMatcher())
    tar_rep = execute_pipeline(ChallengeContext(text="Analyze dist", artifacts=[t_art]), reg)
    assert tar_rep.classification["primary_category"] in {"rev", "pwn"}

    # 4. Bare git archive (objects/??/<hash> without .git directory) is recovered on Iteration 2
    import hashlib, zlib
    blob_data = b"blob 25\x00flag{bare_git_repo_peel}\n"
    oid = hashlib.sha1(blob_data).hexdigest()
    bare_obj = tmp_path / f"{oid[2:]}"
    bare_obj.write_bytes(zlib.compress(blob_data))
    git_tar = tmp_path / "repo.tar.xz"
    with tarfile.open(git_tar, "w:xz") as tf:
        tf.add(bare_obj, arcname=f"repo/objects/{oid[:2]}/{oid[2:]}")
    g_art, _ = triage_file(git_tar, FlagMatcher())
    git_rep = execute_pipeline(ChallengeContext(text="Recover git object", artifacts=[g_art]), reg)
    assert "flag{bare_git_repo_peel}" in git_rep.flags_found
