"""Lightweight pure-stdlib Web UI server and REST API for ctf-tool."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import urllib.parse
import webbrowser
from email.parser import BytesParser
from email.policy import default as email_default_policy
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from ctf_tool import __version__
from ctf_tool.core.executor import verify_flag_candidate
from ctf_tool.core.flag import DEFAULT_FLAG_PATTERN, FlagMatcher
from ctf_tool.core.kb import DEFAULT_KB_PATH, WriteupKB
from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.runner import execute_pipeline
from ctf_tool.core.triage import triage_file
from ctf_tool.plugins.crypto import decode_pipeline
from ctf_tool.plugins.crypto_math import backend_capabilities as crypto_capabilities
from ctf_tool.plugins.forensics import (
    inspect_carved_embedded,
    inspect_eof_trailing,
    inspect_gif,
    inspect_png,
    inspect_text_stego,
    inspect_wav,
)
from ctf_tool.plugins.rev_solvers import rev_backend_capabilities
from ctf_tool.plugins.stego import (
    decode_unicode_snow_stego,
    generate_stego_visual_planes,
    scan_image_stego_deep,
)
from ctf_tool.ui_html import HTML_PAGE


def sanitize_upload_filename(raw_name: str, fallback_idx: int = 0) -> str:
    """Reduce an uploaded filename to a safe basename without directory traversal."""
    cleaned = raw_name.replace("\\", "/").split("/")[-1].strip()
    cleaned = cleaned.replace("\x00", "")
    if not cleaned or cleaned in {".", ".."}:
        return f"upload_{fallback_idx}.bin"
    return cleaned[:160]


def parse_multipart_form(
    content_type: str,
    body: bytes,
) -> tuple[dict[str, str], list[tuple[str, bytes]]]:
    """Parse multipart/form-data cleanly using stdlib email.parser (no deprecated cgi module)."""
    if "multipart/form-data" not in content_type.lower():
        raise ValueError("Expected multipart/form-data content type")

    raw_msg = (
        f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1")
        + body
    )
    msg = BytesParser(policy=email_default_policy).parsebytes(raw_msg)
    if not msg.is_multipart():
        raise ValueError("Malformed multipart payload")

    fields: dict[str, str] = {}
    files: list[tuple[str, bytes]] = []
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        filename = part.get_param("filename", header="content-disposition")
        payload = part.get_payload(decode=True)
        if payload is None:
            raw_p = part.get_payload()
            payload = raw_p.encode("utf-8", errors="replace") if isinstance(raw_p, str) else b""
        if filename is not None:
            safe_name = sanitize_upload_filename(str(filename), len(files))
            files.append((safe_name, payload))
        elif name:
            fields[str(name)] = payload.decode("utf-8", errors="replace")
    return fields, files


def _strip_temp_paths(report_dict: dict[str, Any], tmp_root: Path) -> dict[str, Any]:
    """Replace temporary server upload paths with clean uploaded basenames in JSON responses."""
    tmp_str = str(tmp_root.resolve())
    tmp_raw = str(tmp_root)

    def _clean(val: Any) -> Any:
        if isinstance(val, str):
            for prefix in (tmp_str + "\\", tmp_str + "/", tmp_raw + "\\", tmp_raw + "/"):
                if val.startswith(prefix):
                    return val[len(prefix) :]
            return val
        if isinstance(val, list):
            return [_clean(item) for item in val]
        if isinstance(val, dict):
            return {k: _clean(v) for k, v in val.items()}
        return val

    return _clean(report_dict)


def create_ui_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    plugin_dir: str | None = None,
    kb_path: Path = DEFAULT_KB_PATH,
    max_upload_bytes: int = 128 * 1024 * 1024,
    max_files: int = 64,
) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer serving the CTF-Tool Workbench UI & JSON API."""
    registry = PluginRegistry()
    registry.load_builtin_plugins()
    if plugin_dir:
        registry.load_external_dir(Path(plugin_dir))

    class _UIRequestHandler(BaseHTTPRequestHandler):
        server_version = f"ctf-tool-ui/{__version__}"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> bytes | None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length"})
                return None
            if length <= 0:
                return b""
            if length > max_upload_bytes:
                self._send_json(
                    HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                    {"error": f"Upload exceeds max limit ({max_upload_bytes // (1024 * 1024)} MB)"},
                )
                return None
            return self.rfile.read(length)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                self._send_html(HTML_PAGE)
                return

            if parsed.path in ("/api/health", "/api/info"):
                kb_stats = WriteupKB(kb_path).stats()
                c_caps = dict(crypto_capabilities())
                c_caps["pillow"] = importlib.util.find_spec("PIL") is not None
                c_caps["scapy"] = importlib.util.find_spec("scapy") is not None
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": "ok",
                        "version": __version__,
                        "plugins": [
                            {
                                "name": p.name,
                                "category": p.category,
                                "priority": p.priority,
                                "description": p.description,
                            }
                            for p in registry.all()
                        ],
                        "engines": {
                            "crypto": c_caps,
                            "rev": rev_backend_capabilities(),
                        },
                        "kb_stats": kb_stats,
                    },
                )
                return

            if parsed.path == "/api/kb/search":
                qs = urllib.parse.parse_qs(parsed.query)
                query = (qs.get("q") or [""])[0].strip()
                if not query:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing query parameter 'q'"})
                    return
                try:
                    limit = max(1, min(50, int((qs.get("limit") or ["15"])[0])))
                except ValueError:
                    limit = 15
                hits = WriteupKB(kb_path).search(query, limit=limit)
                self._send_json(HTTPStatus.OK, {"query": query, "hits": hits})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {parsed.path}"})

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            body = self._read_body()
            if body is None:
                return

            if parsed.path == "/api/decode":
                try:
                    req = json.loads(body.decode("utf-8") if body else "{}")
                except json.JSONDecodeError:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                    return
                text = str(req.get("text") or "").strip()
                if not text:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing 'text' field"})
                    return
                flag_regex = str(req.get("flag_regex") or DEFAULT_FLAG_PATTERN)
                flag_prefix = req.get("flag_prefix") or None
                matcher = FlagMatcher(flag_regex, flag_prefix)
                hits = decode_pipeline(text, matcher)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "hits": [
                            {"chain": h.chain, "value": h.value, "flags": h.flags}
                            for h in hits
                        ]
                    },
                )
                return

            if parsed.path == "/api/analyze":
                ctype = self.headers.get("Content-Type", "")
                fields: dict[str, str] = {}
                uploaded_files: list[tuple[str, bytes]] = []

                if "multipart/form-data" in ctype.lower():
                    try:
                        fields, uploaded_files = parse_multipart_form(ctype, body)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
                else:
                    try:
                        raw_json = json.loads(body.decode("utf-8") if body else "{}")
                    except json.JSONDecodeError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON or multipart body"})
                        return
                    for k, v in raw_json.items():
                        if v is not None:
                            fields[str(k)] = str(v)

                if len(uploaded_files) > max_files:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": f"Too many uploaded files (max {max_files})"},
                    )
                    return

                text_val = fields.get("text") or None
                url_val = fields.get("url") or None
                domain_val = fields.get("domain") or None
                handle_val = fields.get("handle") or None
                if not uploaded_files and not text_val and not url_val and not domain_val and not handle_val:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Provide at least one file, inline text, url, domain, or handle"},
                    )
                    return

                flag_regex = fields.get("flag_regex") or DEFAULT_FLAG_PATTERN
                flag_prefix = fields.get("flag_prefix") or None
                allow_net = fields.get("allow_network", "").lower() in {"1", "true", "yes", "on"}
                cats_raw = fields.get("categories", "")
                categories = (
                    {c.strip().lower() for c in cats_raw.split(",") if c.strip()}
                    if cats_raw.strip()
                    else None
                )
                extra: dict[str, Any] = {}
                if domain_val:
                    extra["osint_domain"] = domain_val
                if handle_val:
                    extra["osint_handle"] = handle_val

                with tempfile.TemporaryDirectory(prefix="ctf_ui_") as tmp_dir:
                    tmp_path = Path(tmp_dir)
                    saved_paths: list[Path] = []
                    used_names: set[str] = set()
                    for idx, (fname, fbytes) in enumerate(uploaded_files):
                        cand_name = fname
                        if cand_name in used_names:
                            cand_name = f"{idx}_{fname}"
                        used_names.add(cand_name)
                        dest = (tmp_path / cand_name).resolve()
                        if dest.parent != tmp_path.resolve():
                            continue
                        dest.write_bytes(fbytes)
                        saved_paths.append(dest)

                    ctx = ChallengeContext(
                        files=saved_paths,
                        text=text_val,
                        url=url_val,
                        flag_pattern=flag_regex,
                        flag_prefix=flag_prefix,
                        allow_network=allow_net,
                        extra=extra,
                    )
                    report = execute_pipeline(ctx, registry, categories=categories)
                    cleaned = _strip_temp_paths(report.to_dict(), tmp_path)
                    self._send_json(HTTPStatus.OK, cleaned)
                return

            if parsed.path == "/api/stego/inspect":
                ctype = self.headers.get("Content-Type", "")
                fields: dict[str, str] = {}
                uploaded: list[tuple[str, bytes]] = []
                if "multipart/form-data" in ctype.lower():
                    try:
                        fields, uploaded = parse_multipart_form(ctype, body)
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                        return
                else:
                    try:
                        raw_j = json.loads(body.decode("utf-8") if body else "{}")
                        fields = {str(k): str(v) for k, v in raw_j.items() if v is not None}
                    except json.JSONDecodeError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid payload"})
                        return

                text_val = fields.get("text") or ""
                if not uploaded and not text_val:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Upload an image/audio file or paste Unicode/whitespace text"})
                    return

                flag_regex = fields.get("flag_regex") or DEFAULT_FLAG_PATTERN
                flag_prefix = fields.get("flag_prefix") or None
                matcher = FlagMatcher(flag_regex, flag_prefix)

                all_findings = []
                if text_val:
                    all_findings.extend(inspect_text_stego(text_val, matcher, "inline text"))
                    zw_res = decode_unicode_snow_stego(text_val, matcher)
                else:
                    zw_res = {"zero_width_count": 0, "decoded": []}

                visual_planes: list[dict[str, str]] = []
                deep_strings: list[dict[str, str]] = []
                png_chunks: list[dict[str, Any]] = []
                image_info: dict[str, Any] = {}
                file_meta: dict[str, Any] = {}

                if uploaded:
                    fname, fbytes = uploaded[0]
                    with tempfile.TemporaryDirectory(prefix="ctf_stego_") as td:
                        fpath = Path(td) / fname
                        fpath.write_bytes(fbytes)
                        art, t_finds = triage_file(fpath, matcher)
                        all_findings.extend(t_finds)
                        file_meta = {
                            "filename": fname,
                            "size": art.size,
                            "magic_type": art.magic_type,
                            "entropy": round(art.entropy, 4),
                            "sha256": art.sha256,
                            "md5": art.md5,
                        }
                        if any(k in art.magic_type for k in ("PNG", "JPEG", "GIF", "WebP", "Bitmap")) or fpath.suffix.lower() in {".png", ".bmp", ".gif", ".jpg", ".jpeg", ".webp", ".tif"}:
                            deep = scan_image_stego_deep(fbytes, fname, matcher)
                            image_info = deep.get("image_info", {})
                            png_chunks = deep.get("chunks", [])
                            deep_strings = deep.get("strings", [])
                            all_findings.extend(deep.get("findings", []))
                            visual_planes = generate_stego_visual_planes(fbytes)
                            if "PNG" in art.magic_type:
                                all_findings.extend(inspect_png(fpath, matcher))
                            elif "GIF" in art.magic_type:
                                all_findings.extend(inspect_gif(fpath, matcher))
                            else:
                                all_findings.extend(inspect_eof_trailing(fpath, art, matcher))
                        elif "WAV" in art.magic_type or fpath.suffix.lower() == ".wav":
                            all_findings.extend(inspect_wav(fpath, matcher))
                        elif fbytes:
                            zw_file = decode_unicode_snow_stego(fbytes.decode("utf-8", errors="ignore"), matcher)
                            if zw_file.get("zero_width_count", 0) > zw_res.get("zero_width_count", 0):
                                zw_res = zw_file

                        if art.embedded_signatures:
                            all_findings.extend(inspect_carved_embedded(fpath, art, matcher))

                verified_list = []
                flags_found = []
                seen_v = set()
                for f in all_findings:
                    if not f.flag_candidate:
                        continue
                    v = verify_flag_candidate(f.flag_candidate, flag_prefix, f)
                    k = (v["flag"], v["evidence"])
                    if k not in seen_v:
                        seen_v.add(k)
                        verified_list.append(v)
                    if v["verified"] and v["flag"] not in flags_found:
                        flags_found.append(v["flag"])

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "file": file_meta,
                        "image_info": image_info,
                        "chunks": png_chunks,
                        "planes": visual_planes,
                        "strings": deep_strings,
                        "zero_width": zw_res,
                        "flags_found": flags_found,
                        "verified_flags": verified_list,
                        "findings": [
                            {
                                "plugin": f.plugin,
                                "title": f.title,
                                "detail": f.detail,
                                "confidence": f.confidence,
                                "flag_candidate": f.flag_candidate,
                                "data": f.data,
                            }
                            for f in all_findings
                        ],
                    },
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {parsed.path}"})

    class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True

    return _ReusableThreadingHTTPServer((host, port), _UIRequestHandler)


def start_ui_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    plugin_dir: str | None = None,
    kb_path: Path = DEFAULT_KB_PATH,
    open_browser: bool = False,
) -> None:
    """Start the CTF-Tool Workbench UI server and block until interrupted."""
    server = create_ui_server(host=host, port=port, plugin_dir=plugin_dir, kb_path=kb_path)
    actual_host, actual_port = server.server_address[:2]
    url = f"http://{actual_host}:{actual_port}"
    print(f"CTF-Tool Workbench UI listening on {url} (press Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down CTF-Tool Workbench UI.")
    finally:
        server.server_close()
