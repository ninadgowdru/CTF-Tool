"""Web plugin: passive HTML/JS/HTTP header & JWT claims audit."""

from __future__ import annotations

import base64
import binascii
import json
import re
import urllib.error
import urllib.parse
import urllib.request

from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult
from ctf_tool.plugins.base import BasePlugin

_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*(?![A-Za-z0-9_-])")
_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_SOURCE_MAP_RE = re.compile(r"sourceMappingURL\s*=\s*([^\s*]+)")
_CHARCODE_RE = re.compile(r"String\.fromCharCode\(\s*([0-9,\s]{6,500})\s*\)")
_ATOB_RE = re.compile(r"""atob\(\s*['"]([A-Za-z0-9+/=]{8,512})['"]\s*\)""")
_HIDDEN_INPUT_RE = re.compile(r"""<input[^>]+type=['"]?hidden['"]?[^>]*>""", re.IGNORECASE)
_JS_ROUTE_RE = re.compile(r"""(?:fetch|axios\.\w+|open)\(\s*['"]([/?][A-Za-z0-9_./?&=-]{2,120})['"]""")

_SEC_HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
)

_WEB_SOURCE_RULES: tuple[tuple[str, str, re.Pattern[str], str, str], ...] = (
    (
        "SQL Injection",
        "Potential unparameterized SQL query (SQLi)",
        re.compile(r"""(?:execute|query|mysqli_query|cursor\.execute)\s*\(\s*(?:f['"]|['"][^'"]*['"]\s*[+%.]|.*\$_(?:GET|POST|REQUEST|COOKIE))""", re.IGNORECASE),
        "high",
        "Use parameterized/prepared statements (`cursor.execute('SELECT ... WHERE id=?', (val,))`).",
    ),
    (
        "SSTI",
        "Potential Server-Side Template Injection (SSTI)",
        re.compile(r"""(?:render_template_string|jinja2\.Template|mako\.template\.Template)\s*\([^)]*(?:request\.|f['"]|[+%]|\.format\()"""),
        "high",
        "Never pass user input as a template string; pass variables into `render_template('file.html', val=val)`.",
    ),
    (
        "XSS",
        "Potential Cross-Site Scripting (XSS) sink",
        re.compile(r"""(?:\.innerHTML\s*=|document\.write\s*\(|dangerouslySetInnerHTML|\|safe\b|Markup\s*\(|echo\s+\$_(?:GET|POST|REQUEST))"""),
        "medium",
        "Use safe DOM text APIs (`textContent`) and automatic contextual HTML escaping.",
    ),
    (
        "SSRF",
        "Potential Server-Side Request Forgery (SSRF)",
        re.compile(r"""(?:requests\.(?:get|post|request)|urllib\.request\.urlopen|fetch|curl_exec|file_get_contents)\s*\([^)]*(?:request\.|req\.|params|args|\$_(?:GET|POST))"""),
        "medium",
        "Validate destination URLs against an explicit host/scheme allowlist and block private/metadata IP ranges.",
    ),
    (
        "LFI/Path Traversal",
        "Potential LFI / Path Traversal sink",
        re.compile(r"""(?:(?:include|require|include_once|require_once)\s*\(?[^;]*\$_(?:GET|POST|REQUEST)|(?:open|send_file|send_from_directory|readFile)\s*\([^)]*(?:request\.|req\.|params|\$_(?:GET|POST)))"""),
        "high",
        "Canonicalize paths (`os.path.realpath`), enforce a base-directory prefix check, or map IDs via an allowlist.",
    ),
    (
        "File Upload",
        "Potential unrestricted file upload handling",
        re.compile(r"""(?:move_uploaded_file\s*\(|\.save\s*\([^)]*filename)"""),
        "medium",
        "Sanitize filenames (`secure_filename`), enforce an extension allowlist, store outside webroot, and generate random names.",
    ),
    (
        "Auth / Loose Comparison",
        "Hardcoded secret or loose PHP equality on auth/token check",
        re.compile(r"""(?:SECRET_KEY\s*=\s*['"][^'"]{4,}['"]|jwt\.decode\([^)]*verify\s*=\s*False|\$_(?:GET|POST|COOKIE)\[[^\]]+\]\s*==\s*|strcmp\s*\([^)]+\)\s*==\s*0)"""),
        "medium",
        "Load secrets from environment/KMS, require strict `===` / constant-time `hash_equals()`, and verify JWT signatures.",
    ),
    (
        "IDOR",
        "Direct object ID lookup from request parameter (check authorization)",
        re.compile(r"""(?:\.get\(\s*(?:request|req)\.(?:args|params|query)|WHERE\s+\w*id\s*=\s*\$_(?:GET|POST)|req\.params\.id\b)""", re.IGNORECASE),
        "low",
        "Enforce server-side object ownership / role checks before returning or modifying records by ID.",
    ),
    (
        "Command Injection",
        "Potential OS command execution sink with dynamic/request input",
        re.compile(r"""(?:(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_output))\s*\([^)]*(?:request\.|req\.|f['"]|\+|shell\s*=\s*True)|(?:shell_exec|passthru|system|exec)\s*\([^)]*\$_(?:GET|POST|REQUEST))"""),
        "high",
        "Avoid shell=True and pass argument lists directly to subprocess with strict allowlisted inputs.",
    ),
    (
        "Insecure Deserialization",
        "Unsafe deserialization of potentially untrusted data",
        re.compile(r"""(?:pickle\.loads?\s*\(|yaml\.load\s*\([^)]*(?!SafeLoader)|unserialize\s*\(\s*\$_(?:GET|POST|COOKIE|REQUEST)|ObjectInputStream\b)"""),
        "high",
        "Use safe data formats (JSON), yaml.safe_load(), or HMAC-signed/type-restricted deserializers.",
    ),
    (
        "XXE",
        "XML parser without explicit external entity / DTD hardening",
        re.compile(r"""(?:lxml\.etree\.(?:XMLParser|fromstring|parse)|xml\.dom\.minidom\.parse|DocumentBuilderFactory\.newInstance|simplexml_load_string)"""),
        "medium",
        "Disable DTDs and external entities (`defusedxml` in Python or `disallow-doctype-decl` in Java/PHP).",
    ),
    (
        "Prototype Pollution",
        "Dynamic JS object property/merge assignment without __proto__ guard",
        re.compile(r"""(?:Object\.assign\s*\(\s*\{\}\s*,|for\s*\([^)]*\bin\b[^)]*\)[^{]*\{[^}]*\[\s*\w+\s*\]\s*=|\[\s*req\.(?:body|query|params)\.\w+\s*\])"""),
        "medium",
        "Reject `__proto__`, `constructor`, and `prototype` keys or use `Object.create(null)` / `Map` for untrusted keys.",
    ),
    (
        "Open Redirect / CORS",
        "Unvalidated redirect target or permissive credentialed CORS header",
        re.compile(r"""(?:redirect\(\s*(?:request|req)\.(?:args|query|form|params)|Access-Control-Allow-Credentials['":\s]+true)""", re.IGNORECASE),
        "medium",
        "Validate redirect targets against relative paths or allowlisted origins, and avoid wildcard/reflected CORS with credentials.",
    ),
    (
        "Host Header Trust",
        "Trusted Host / X-Forwarded-Host header used in URL/reset generation",
        re.compile(r"""(?:request\.headers\.get\(\s*['"](?:Host|X-Forwarded-Host)['"]|req\.headers\[['"](?:host|x-forwarded-host)['"]\]|\$_SERVER\[['"](?:HTTP_HOST|HTTP_X_FORWARDED_HOST)['"]\])"""),
        "low",
        "Use a configured canonical server hostname instead of trusting incoming Host/X-Forwarded-Host headers.",
    ),
)


def _b64url_json(segment: str) -> dict[str, object] | None:
    padded = segment + "=" * ((4 - len(segment) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else None
    except (binascii.Error, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None


def inspect_jwts(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Decode JWT tokens and audit header/claim configuration passively."""
    findings: list[Finding] = []
    seen: set[str] = set()
    for match in _JWT_RE.finditer(text):
        token = match.group(0)
        if token in seen:
            continue
        seen.add(token)
        parts = token.split(".")
        header = _b64url_json(parts[0])
        payload = _b64url_json(parts[1])
        if header is None or payload is None:
            continue
        alg = str(header.get("alg", ""))
        issues: list[str] = []
        if alg.lower() == "none":
            issues.append("alg=none")
        for hdr_key in ("kid", "jku", "x5u"):
            if hdr_key in header:
                issues.append(f"untrusted header param '{hdr_key}'")
        if "exp" not in payload:
            issues.append("missing exp")
        flags = matcher.find_flags(json.dumps(payload))
        findings.append(
            Finding(
                plugin="web",
                title="JWT decoded",
                detail=(
                    f"[{source}] alg={alg!r}, claims={json.dumps(payload)[:180]}"
                    + (f" | audit: {', '.join(issues)}" if issues else "")
                ),
                confidence="high" if flags else ("medium" if issues else "info"),
                flag_candidate=flags[0] if flags else None,
                data={"header": header, "payload": payload, "issues": issues},
            )
        )
    return findings


def inspect_html_artifacts(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Extract HTML comments, source maps, and flag matches from web source text."""
    findings: list[Finding] = []
    for m in _HTML_COMMENT_RE.finditer(text):
        comment = " ".join(m.group(1).split())
        if not comment:
            continue
        flags = matcher.find_flags(comment)
        findings.append(
            Finding(
                plugin="web",
                title="HTML comment found",
                detail=f"[{source}] <!-- {comment[:180]} -->",
                confidence="high" if flags else "low",
                flag_candidate=flags[0] if flags else None,
            )
        )

    for m in _SOURCE_MAP_RE.finditer(text):
        findings.append(
            Finding(
                plugin="web",
                title="Source map reference detected",
                detail=f"[{source}] sourceMappingURL={m.group(1)}",
                confidence="info",
            )
        )

    for m in _CHARCODE_RE.finditer(text):
        try:
            nums = [int(x.strip()) for x in m.group(1).split(",") if x.strip()]
            if all(9 <= n <= 126 for n in nums):
                decoded = bytes(nums).decode("ascii", errors="ignore")
                flags = matcher.find_flags(decoded)
                findings.append(
                    Finding(
                        plugin="web",
                        title="Decoded JS String.fromCharCode()",
                        detail=f"[{source}] {decoded[:180]}",
                        confidence="high" if flags else "medium",
                        flag_candidate=flags[0] if flags else None,
                    )
                )
        except ValueError:
            pass

    for m in _ATOB_RE.finditer(text):
        try:
            decoded = base64.b64decode(m.group(1)).decode("utf-8", errors="ignore")
            if decoded:
                flags = matcher.find_flags(decoded)
                findings.append(
                    Finding(
                        plugin="web",
                        title="Decoded JS atob()",
                        detail=f"[{source}] {decoded[:180]}",
                        confidence="high" if flags else "medium",
                        flag_candidate=flags[0] if flags else None,
                    )
                )
        except (binascii.Error, ValueError):
            pass

    for m in _HIDDEN_INPUT_RE.finditer(text):
        tag = " ".join(m.group(0).split())
        flags = matcher.find_flags(tag)
        findings.append(
            Finding(
                plugin="web",
                title="Hidden HTML form input",
                detail=f"[{source}] {tag[:180]}",
                confidence="high" if flags else "low",
                flag_candidate=flags[0] if flags else None,
            )
        )

    routes = sorted(set(_JS_ROUTE_RE.findall(text)))[:15]
    if routes:
        findings.append(
            Finding(
                plugin="web",
                title="Client-side API/endpoint references",
                detail=f"[{source}] {', '.join(routes)}",
                confidence="info",
                data={"routes": routes},
            )
        )
    return findings


def audit_http_transcript(text: str, matcher: FlagMatcher, source: str) -> list[Finding]:
    """Audit raw HTTP request/response transcripts and server route/auth definitions."""
    findings: list[Finding] = []
    # Basic auth header decoding
    for m in re.finditer(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]{4,128})", text, re.IGNORECASE):
        try:
            creds = base64.b64decode(m.group(1)).decode("utf-8", errors="replace")
            flags = matcher.find_flags(creds)
            findings.append(
                Finding(
                    plugin="web",
                    title="HTTP Basic Auth credentials decoded",
                    detail=f"[{source}] {creds[:120]}",
                    confidence="high" if flags else "medium",
                    flag_candidate=flags[0] if flags else None,
                )
            )
        except (binascii.Error, ValueError):
            pass

    # Server version/tech leak & insecure cookie flags in transcripts
    for hdr in ("Server", "X-Powered-By"):
        hm = re.search(rf"^{hdr}:\s*([^\r\n]+)", text, re.IGNORECASE | re.MULTILINE)
        if hm:
            findings.append(
                Finding(
                    plugin="web",
                    title=f"HTTP response header disclosure ({hdr})",
                    detail=f"[{source}] {hdr}: {hm.group(1).strip()[:100]}",
                    confidence="info",
                )
            )

    routes = re.findall(r"""@(?:app|router|bp)\.(?:route|get|post|put|delete)\(\s*['"]([^'"]{1,100})['"]""", text)
    if routes:
        findings.append(
            Finding(
                plugin="web",
                title="Web server endpoints mapped",
                detail=f"[{source}] routes={routes[:15]}",
                confidence="info",
                data={"routes": routes[:30]},
            )
        )
    return findings


def audit_web_source(text: str, source: str) -> list[Finding]:
    """Static security audit for backend/frontend web source code (SQLi/XSS/SSTI/SSRF/IDOR/Auth/Upload/LFI)."""
    findings: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue
        for category_tag, title, pattern, conf, remediation in _WEB_SOURCE_RULES:
            if pattern.search(stripped):
                findings.append(
                    Finding(
                        plugin="web",
                        title=f"[{category_tag}] {title}",
                        detail=f"[{source}:{lineno}] `{stripped[:120]}` -> {remediation}",
                        confidence=conf,
                        data={"line": lineno, "web_class": category_tag, "remediation": remediation},
                    )
                )
    return findings


def _passive_http_fetch(url: str) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "ctf-tool/0.1 (passive-audit)"},
    )
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
        headers = {k: v for k, v in resp.headers.items()}
        body = resp.read(262_144).decode("utf-8", errors="replace")
        return resp.status, headers, body


class WebPlugin(BasePlugin):
    """Passive web header, HTML/JS artifact, and JWT claims inspector."""

    name = "web"
    category = "web"
    description = "JWT decoder/audit, HTML comment & source-map inspector, optional passive GET header check"
    priority = 35

    def applies_to(self, ctx: ChallengeContext) -> bool:
        if ctx.url or ctx.text:
            return True
        return any(
            a.path.suffix.lower() in {".html", ".htm", ".js", ".ts", ".jsx", ".tsx", ".py", ".php", ".sql", ".json", ".txt", ".http"}
            for a in ctx.artifacts
        )

    def run(self, ctx: ChallengeContext) -> PluginResult:
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []
        notes: list[str] = []

        if ctx.text:
            findings.extend(inspect_jwts(ctx.text, matcher, "inline text"))
            findings.extend(inspect_html_artifacts(ctx.text, matcher, "inline text"))
            findings.extend(audit_http_transcript(ctx.text, matcher, "inline text"))
            findings.extend(audit_web_source(ctx.text, "inline text"))

        for artifact in ctx.artifacts:
            if artifact.size > 1024 * 1024:
                continue
            sfx = artifact.path.suffix.lower()
            if sfx in {".html", ".htm", ".js", ".ts", ".jsx", ".tsx", ".py", ".php", ".sql", ".json", ".txt", ".http"}:
                content = artifact.path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(inspect_jwts(content, matcher, artifact.path.name))
                findings.extend(inspect_html_artifacts(content, matcher, artifact.path.name))
                findings.extend(audit_http_transcript(content, matcher, artifact.path.name))
                if sfx in {".py", ".php", ".js", ".ts", ".jsx", ".tsx", ".html"}:
                    findings.extend(audit_web_source(content, artifact.path.name))

        if ctx.url:
            if not ctx.allow_network:
                notes.append("URL provided, but network checks disabled (pass --allow-network for passive GET audit)")
            else:
                parsed = urllib.parse.urlparse(ctx.url)
                if parsed.scheme not in {"http", "https"}:
                    notes.append(f"Skipped unsupported URL scheme: {parsed.scheme}")
                else:
                    try:
                        status, headers, body = _passive_http_fetch(ctx.url)
                        missing = [h for h in _SEC_HEADERS if h.lower() not in {k.lower() for k in headers}]
                        server = headers.get("Server", headers.get("server", ""))
                        h_low = {k.lower(): v for k, v in headers.items()}
                        if h_low.get("access-control-allow-origin") == "*" and h_low.get("access-control-allow-credentials", "").lower() == "true":
                            missing.append("CORS wildcard+credentials conflict")
                        set_cookie = h_low.get("set-cookie", "")
                        if set_cookie and "httponly" not in set_cookie.lower():
                            missing.append("Set-Cookie missing HttpOnly")
                        if set_cookie and "samesite" not in set_cookie.lower():
                            missing.append("Set-Cookie missing SameSite")
                        findings.append(
                            Finding(
                                plugin=self.name,
                                title=f"Passive HTTP GET {ctx.url} (status {status})",
                                detail=f"Server={server!r}, missing security headers={missing}",
                                confidence="info",
                                data={"status": status, "headers": headers},
                            )
                        )
                        for flag in matcher.find_flags(body):
                            findings.append(
                                Finding(
                                    plugin=self.name,
                                    title="Flag match in HTTP response body",
                                    detail=f"Found `{flag}` at {ctx.url}",
                                    confidence="high",
                                    flag_candidate=flag,
                                )
                            )
                        findings.extend(inspect_jwts(json.dumps(headers) + "\n" + body, matcher, ctx.url))
                        findings.extend(inspect_html_artifacts(body, matcher, ctx.url))
                    except (urllib.error.URLError, TimeoutError, OSError) as exc:
                        notes.append(f"Passive HTTP fetch failed: {exc}")

        return PluginResult(
            plugin_name=self.name,
            category=self.category,
            ran=True,
            findings=findings,
            notes=notes,
        )
