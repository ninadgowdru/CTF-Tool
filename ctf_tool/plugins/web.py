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

_SEC_HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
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
            a.path.suffix.lower() in {".html", ".htm", ".js", ".json", ".txt", ".http"}
            for a in ctx.artifacts
        )

    def run(self, ctx: ChallengeContext) -> PluginResult:
        matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
        findings: list[Finding] = []
        notes: list[str] = []

        if ctx.text:
            findings.extend(inspect_jwts(ctx.text, matcher, "inline text"))
            findings.extend(inspect_html_artifacts(ctx.text, matcher, "inline text"))

        for artifact in ctx.artifacts:
            if artifact.size > 1024 * 1024:
                continue
            if artifact.path.suffix.lower() in {".html", ".htm", ".js", ".json", ".txt", ".http"}:
                content = artifact.path.read_text(encoding="utf-8", errors="ignore")
                findings.extend(inspect_jwts(content, matcher, artifact.path.name))
                findings.extend(inspect_html_artifacts(content, matcher, artifact.path.name))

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
