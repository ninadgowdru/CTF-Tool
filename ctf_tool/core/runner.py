"""Pipeline runner orchestrating universal triage and category plugins."""

from __future__ import annotations

from pathlib import Path

from ctf_tool.core.classifier import classify_challenge
from ctf_tool.core.flag import FlagMatcher
from ctf_tool.core.kb import match_playbook
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult, RunReport
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.triage import triage_file


def execute_pipeline(
    ctx: ChallengeContext,
    registry: PluginRegistry,
    categories: set[str] | None = None,
) -> RunReport:
    """Run universal file triage followed by matching category plugins."""
    matcher = FlagMatcher(ctx.flag_pattern, ctx.flag_prefix)
    triage_findings: list[Finding] = []

    for path in ctx.files:
        if not path.is_file():
            triage_findings.append(
                Finding(
                    plugin="triage",
                    title="Missing or non-file input",
                    detail=f"Skipped non-file path: {path}",
                    confidence="low",
                )
            )
            continue
        artifact, findings = triage_file(path, matcher)
        ctx.artifacts.append(artifact)
        triage_findings.extend(findings)

    if ctx.text:
        for flag in matcher.find_flags(ctx.text):
            triage_findings.append(
                Finding(
                    plugin="triage",
                    title="Direct flag match in inline text",
                    detail=f"Found `{flag}`",
                    confidence="high",
                    flag_candidate=flag,
                )
            )

    results: list[PluginResult] = []
    for plugin in registry.filter_by_categories(categories):
        if not plugin.applies_to(ctx):
            results.append(
                PluginResult(
                    plugin_name=plugin.name,
                    category=plugin.category,
                    ran=False,
                    notes=["Skipped (no matching inputs)"],
                )
            )
            continue
        try:
            res = plugin.run(ctx)
        except Exception as exc:  # pragma: no cover - defensive plugin isolation
            res = PluginResult(
                plugin_name=plugin.name,
                category=plugin.category,
                ran=True,
                error=f"{type(exc).__name__}: {exc}",
            )
        results.append(res)

    flags_found: list[str] = []
    seen_flags: set[str] = set()
    all_findings = list(triage_findings)
    for res in results:
        all_findings.extend(res.findings)
    for finding in all_findings:
        if finding.flag_candidate and finding.flag_candidate not in seen_flags:
            seen_flags.add(finding.flag_candidate)
            flags_found.append(finding.flag_candidate)

    matched_cards = match_playbook(ctx.artifacts, all_findings, ctx.text)
    playbook_hints = [
        {
            "id": card.id,
            "category": card.category,
            "title": card.title,
            "summary": card.summary,
            "next_steps": list(card.next_steps),
        }
        for card in matched_cards
    ]

    cls_res = classify_challenge(ctx.text, ctx.artifacts, ctx.url)
    classification = {
        "primary_category": cls_res.primary_category,
        "top_categories": cls_res.top_categories,
        "scores": cls_res.scores,
        "signals": cls_res.signals,
    }

    return RunReport(
        triage=ctx.artifacts,
        triage_findings=triage_findings,
        results=results,
        flags_found=flags_found,
        playbook_hints=playbook_hints,
        classification=classification,
    )


def expand_input_paths(raw_paths: list[str]) -> list[Path]:
    """Expand files and shallow directory contents into sorted file paths."""
    paths: list[Path] = []
    seen: set[Path] = set()
    for raw in raw_paths:
        p = Path(raw)
        if p.is_dir():
            for child in sorted(p.iterdir()):
                if child.is_file() and child not in seen:
                    seen.add(child)
                    paths.append(child)
        elif p not in seen:
            seen.add(p)
            paths.append(p)
    return paths
