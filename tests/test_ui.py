"""Tests for the local Web UI server, multipart upload handling, decode/KB APIs, and security guards."""

from __future__ import annotations

import base64
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

from ctf_tool.cli import build_parser
from ctf_tool.ui import create_ui_server, parse_multipart_form, sanitize_upload_filename


def _build_multipart_body(
    fields: dict[str, str],
    files: list[tuple[str, bytes]],
    boundary: str = "----CTFTestBoundary777",
) -> tuple[str, bytes]:
    chunks: list[bytes] = []
    for k, v in fields.items():
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
                f"{v}\r\n"
            ).encode("utf-8")
        )
    for fname, data in files:
        chunks.append(
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="files"; filename="{fname}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n"
            ).encode("utf-8")
            + data
            + b"\r\n"
        )
    chunks.append(f"--{boundary}--\r\n".encode("utf-8"))
    return f"multipart/form-data; boundary={boundary}", b"".join(chunks)


def test_sanitize_filename_and_multipart_parser() -> None:
    assert sanitize_upload_filename("../../etc/passwd") == "passwd"
    assert sanitize_upload_filename(r"C:\evil\path\secret.bin") == "secret.bin"
    assert sanitize_upload_filename("..") == "upload_0.bin"

    ctype, body = _build_multipart_body(
        {"flag_prefix": "CTF", "text": "hello"},
        [("../nested/chall.txt", b"CTF{raw_bytes}")],
    )
    fields, files = parse_multipart_form(ctype, body)
    assert fields["flag_prefix"] == "CTF"
    assert fields["text"] == "hello"
    assert files == [("chall.txt", b"CTF{raw_bytes}")]


def test_ui_server_end_to_end_upload_decode_kb_and_limits(tmp_path: Path) -> None:
    srv = create_ui_server(
        host="127.0.0.1",
        port=0,
        kb_path=tmp_path / "ui_kb.db",
        max_upload_bytes=64 * 1024,
    )
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"

    try:
        # 1. GET / serves the multi-workspace workbench HTML page
        with urllib.request.urlopen(f"{base_url}/") as resp:
            assert resp.status == 200
            html = resp.read().decode("utf-8")
            assert "CTF-Tool" in html
            for ws_title in ("Auto-Triage Hub", "Steganography Lab", "OSINT Investigator", "Crypto Lab", "Forensics Lab", "Reverse Engineering", "Pwn & Binary Audit", "Web Security Lab", "Misc & Puzzles"):
                assert ws_title in html
            assert "/api/analyze" in html
            assert "/api/stego/inspect" in html

        # 2. GET /api/info returns engines & plugins
        with urllib.request.urlopen(f"{base_url}/api/info") as resp:
            info = json.loads(resp.read().decode("utf-8"))
            assert info["status"] == "ok"
            assert any(p["name"] == "crypto" for p in info["plugins"])
            assert "z3" in info["engines"]["crypto"]

        # 3. POST /api/analyze with multipart multi-file upload recovers Base64 flag & RSA flag
        n = 2 ** 512 + 15
        c_rsa = pow(int.from_bytes(b"CTF{ui_rsa_upload_ok}", "big"), 3)
        b64_payload = base64.b64encode(b"CTF{ui_b64_upload_ok}")
        ctype, body = _build_multipart_body(
            {"flag_prefix": "CTF"},
            [
                ("../dir_escape/clue.txt", b64_payload),
                ("rsa_params.txt", f"n = {n}\ne = 3\nc = {c_rsa}\n".encode("utf-8")),
            ],
        )
        req = urllib.request.Request(
            f"{base_url}/api/analyze",
            data=body,
            headers={"Content-Type": ctype},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            rep = json.loads(resp.read().decode("utf-8"))
            assert "CTF{ui_b64_upload_ok}" in rep["flags_found"]
            assert "CTF{ui_rsa_upload_ok}" in rep["flags_found"]
            assert len(rep["triage"]) == 2
            # Temp path prefix must be stripped cleanly in JSON response
            assert rep["triage"][0]["path"] in {"clue.txt", "rsa_params.txt"}

        # 4. POST /api/decode scratchpad
        dec_req = urllib.request.Request(
            f"{base_url}/api/decode",
            data=json.dumps({"text": base64.b64encode(b"CTF{ui_decode_ok}").decode(), "flag_prefix": "CTF"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(dec_req) as resp:
            dec = json.loads(resp.read().decode("utf-8"))
            assert any("CTF{ui_decode_ok}" in h["flags"] for h in dec["hits"])

        # 5. GET /api/kb/search
        with urllib.request.urlopen(f"{base_url}/api/kb/search?q=rsa") as resp:
            kb_res = json.loads(resp.read().decode("utf-8"))
            assert kb_res["hits"]

        # 5b. Category-focused workspace execution (e.g. OSINT Investigator)
        osint_ctype, osint_body = _build_multipart_body(
            {"categories": "osint", "flag_prefix": "CTF"},
            [("clue_note.txt", b"GPS 37.7749, -122.4194 contact admin@ctf.example CTF{osint_ws_ok}")],
        )
        osint_req = urllib.request.Request(
            f"{base_url}/api/analyze",
            data=osint_body,
            headers={"Content-Type": osint_ctype},
            method="POST",
        )
        with urllib.request.urlopen(osint_req) as resp:
            osint_rep = json.loads(resp.read().decode("utf-8"))
            assert [r["category"] for r in osint_rep["results"]] == ["osint"]
            assert "CTF{osint_ws_ok}" in osint_rep["flags_found"]

        # 5c. Steganography Studio visual bit-plane slicing + LSB & Zero-Width extraction
        import importlib.util
        import io as _io

        if importlib.util.find_spec("PIL") is not None:
            from PIL import Image

            secret_b = b"CTF{stego_studio_ok}\x00"
            bits = [(b >> (7 - i)) & 1 for b in secret_b for i in range(8)]
            im = Image.new("RGB", (64, 8), (90, 90, 90))
            px = list(im.get_flattened_data() if hasattr(im, "get_flattened_data") else im.getdata())
            for i, bit in enumerate(bits):
                r, g, b = px[i]
                px[i] = ((r & ~1) | bit, g, b)
            im.putdata(px)
            png_buf = _io.BytesIO()
            im.save(png_buf, format="PNG")

            zwc = "".join("\u200b" if bit == "0" else "\u200c" for ch in "CTF{zw_ok}" for bit in f"{ord(ch):08b}")
            s_ctype, s_body = _build_multipart_body(
                {"flag_prefix": "CTF", "text": f"normal {zwc}text"},
                [("hidden.png", png_buf.getvalue())],
            )
            s_req = urllib.request.Request(
                f"{base_url}/api/stego/inspect",
                data=s_body,
                headers={"Content-Type": s_ctype},
                method="POST",
            )
            with urllib.request.urlopen(s_req) as resp:
                st = json.loads(resp.read().decode("utf-8"))
                assert "CTF{stego_studio_ok}" in st["flags_found"]
                assert any(d["flags"] == ["CTF{zw_ok}"] for d in st["zero_width"]["decoded"])
                assert len(st["planes"]) >= 8
                assert st["planes"][0]["src"].startswith("data:image/png;base64,")
                assert any(c["type"] == "IHDR" for c in st["chunks"])

        # 6. Upload limit enforcement (413 Payload Too Large)
        ctype_big, big_body = _build_multipart_body({}, [("huge.bin", b"A" * (80 * 1024))])
        big_req = urllib.request.Request(
            f"{base_url}/api/analyze",
            data=big_body,
            headers={"Content-Type": ctype_big},
            method="POST",
        )
        try:
            urllib.request.urlopen(big_req)
            raise AssertionError("Expected HTTP 413 for oversized payload")
        except urllib.error.HTTPError as exc:
            assert exc.code == 413
    finally:
        srv.shutdown()
        srv.server_close()


def test_cli_ui_parser_arguments() -> None:
    parser = build_parser()
    args = parser.parse_args(["ui", "--host", "127.0.0.1", "--port", "9090", "--open"])
    assert args.command == "ui"
    assert args.host == "127.0.0.1"
    assert args.port == 9090
    assert args.open is True
