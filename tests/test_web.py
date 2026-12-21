"""Tests for the WebPlugin (JWT decoding and HTML artifact inspection)."""

from __future__ import annotations

import base64
import json
from pathlib import Path

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext
from ctf_tool.core.triage import triage_file
from ctf_tool.plugins.web import WebPlugin, audit_web_source, inspect_html_artifacts, inspect_jwts


def _b64url(obj: dict[str, object]) -> str:
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def test_jwt_audit() -> None:
    token = f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url({'user': 'guest', 'flag': 'CTF{jwt_claims}'})}."
    findings = inspect_jwts(f"Authorization: Bearer {token}", FlagMatcher(prefix="CTF"), "inline")
    assert len(findings) == 1
    assert findings[0].flag_candidate == "CTF{jwt_claims}"
    assert "alg=none" in findings[0].data["issues"]
    assert "missing exp" in findings[0].data["issues"]


def test_html_comment_and_sourcemap(tmp_path: Path) -> None:
    html = tmp_path / "index.html"
    html.write_text(
        "<html><!-- debug: CTF{html_comment_flag} --><script>//# sourceMappingURL=app.js.map</script></html>",
        encoding="utf-8",
    )
    findings = inspect_html_artifacts(html.read_text(), FlagMatcher(prefix="CTF"), "index.html")
    assert any(f.flag_candidate == "CTF{html_comment_flag}" for f in findings)
    assert any("Source map" in f.title for f in findings)

    art, _ = triage_file(html, FlagMatcher(prefix="CTF"))
    ctx = ChallengeContext(files=[html], artifacts=[art], flag_prefix="CTF")
    res = WebPlugin().run(ctx)
    assert res.ran
    assert any(f.flag_candidate == "CTF{html_comment_flag}" for f in res.findings)


def test_js_atob_charcode_and_hidden_input() -> None:
    b64 = base64.b64encode(b"CTF{js_atob_ok}").decode()
    nums = ", ".join(str(b) for b in b"CTF{charcode_ok}")
    html = (
        f'<form><input type="hidden" name="secret" value="CTF{{hidden_inp}}"></form>'
        f'<script>const a = atob("{b64}"); const b = String.fromCharCode({nums});</script>'
    )
    findings = inspect_html_artifacts(html, FlagMatcher(prefix="CTF"), "app.html")
    flags = {f.flag_candidate for f in findings if f.flag_candidate}
    assert {"CTF{js_atob_ok}", "CTF{charcode_ok}", "CTF{hidden_inp}"} <= flags


def test_web_source_audit_all_classes() -> None:
    app_py = (
        "SECRET_KEY = 'dev-secret'\n"
        "cursor.execute(f'SELECT * FROM users WHERE name={user}')\n"
        "return render_template_string(request.args.get('tpl'))\n"
        "r = requests.get(request.args.get('url'))\n"
        "return open(os.path.join('/var/www', request.args.get('file'))).read()\n"
        "f.save(os.path.join('/uploads', file.filename))\n"
        "obj = Item.query.get(request.args.get('id'))\n"
        "html = '<div x=\"' + val + '\">'  # plus innerHTML sink below\n"
        "el.innerHTML = userInput;\n"
    )
    findings = audit_web_source(app_py, "app.py")
    classes = {f.data.get("web_class") for f in findings}
    assert {"SQL Injection", "SSTI", "SSRF", "LFI/Path Traversal", "File Upload", "Auth / Loose Comparison", "IDOR", "XSS"} <= classes


def test_portswigger_extended_web_audit_and_jwt_header_checks() -> None:
    app_src = (
        "subprocess.run(cmd, shell=True)\n"
        "data = pickle.loads(raw)\n"
        "tree = lxml.etree.fromstring(xml_body)\n"
        "Object.assign({}, JSON.parse(req.body))\n"
        "return redirect(request.args.get('next'))\n"
        "host = request.headers.get('X-Forwarded-Host')\n"
    )
    findings = audit_web_source(app_src, "server.py")
    classes = {f.data.get("web_class") for f in findings}
    assert {
        "Command Injection",
        "Insecure Deserialization",
        "XXE",
        "Prototype Pollution",
        "Open Redirect / CORS",
        "Host Header Trust",
    } <= classes

    import base64
    import json

    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": "../../key", "jku": "https://x"}).encode()).decode().rstrip("=")
    pl = base64.urlsafe_b64encode(json.dumps({"sub": "user"}).encode()).decode().rstrip("=")
    jwt_res = inspect_jwts(f"{hdr}.{pl}.sig", FlagMatcher(), "req")
    assert jwt_res and "untrusted header param 'kid'" in jwt_res[0].data["issues"]
    assert "untrusted header param 'jku'" in jwt_res[0].data["issues"]


def test_http_transcript_basic_auth_and_route_audit() -> None:
    import base64
    from ctf_tool.plugins.web import audit_http_transcript

    b64 = base64.b64encode(b"admin:CTF{basic_auth_ok}").decode()
    raw_http = (
        f"GET /admin HTTP/1.1\nAuthorization: Basic {b64}\n"
        "X-Powered-By: Flask\n@app.route('/admin/users')\n"
    )
    hits = audit_http_transcript(raw_http, FlagMatcher(prefix="CTF"), "req.http")
    assert any(f.flag_candidate == "CTF{basic_auth_ok}" for f in hits)
    assert any("endpoints mapped" in f.title for f in hits)
