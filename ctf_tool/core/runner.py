"""Pipeline runner orchestrating triage, classification, strategy planning, iterative execution, and verification."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from ctf_tool.core.classifier import classify_challenge
from ctf_tool.core.executor import (
    build_solution_explanation,
    extract_safe_intermediate_artifacts,
    verify_flag_candidate,
)
from ctf_tool.core.flag import KNOWN_CTF_PREFIXES, FlagMatcher
from ctf_tool.core.kb import match_playbook
from ctf_tool.core.llm import LLMProvider
from ctf_tool.core.models import ChallengeContext, Finding, PluginResult, RunReport
from ctf_tool.core.planner import plan_strategy
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.triage import triage_file


def _run_plugin_list(
    plugins_by_name: dict[str, Any],
    ordered_names: list[str],
    ctx: ChallengeContext,
) -> list[PluginResult]:
    results: list[PluginResult] = []
    ran_names: set[str] = set()
    for pname in ordered_names:
        plugin = plugins_by_name.get(pname)
        if plugin is None or pname in ran_names:
            continue
        ran_names.add(pname)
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

    for plugin in plugins_by_name.values():
        if plugin.name not in ran_names:
            results.append(
                PluginResult(
                    plugin_name=plugin.name,
                    category=plugin.category,
                    ran=False,
                    notes=["Skipped (no matching inputs)"],
                )
            )
    return results


def execute_pipeline(
    ctx: ChallengeContext,
    registry: PluginRegistry,
    categories: set[str] | None = None,
    max_iterations: int = 2,
    llm_provider: LLMProvider | None = None,
) -> RunReport:
    """Execute Triage -> Classification -> Strategy Planning -> Iterative Solvers -> Verification -> Explanation."""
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

    # Classification & Strategy Planning
    cls_res = classify_challenge(ctx.text, ctx.artifacts, ctx.url)
    candidate_plugins = registry.filter_by_categories(categories)
    plugins_by_name = {p.name: p for p in candidate_plugins}
    strategy = plan_strategy(ctx, cls_res, candidate_plugins)
    strategy_dicts = [h.to_dict() for h in strategy.hypotheses]

    if llm_provider and llm_provider.is_enabled() and not ctx.extra.get("benchmark_blind"):
        advisory = llm_provider.suggest_hypotheses(
            {
                "primary": cls_res.primary_category,
                "top3": cls_res.top_categories,
                "artifacts": [a.magic_type for a in ctx.artifacts],
            }
        )
        if advisory:
            strategy_dicts.append(
                {
                    "id": "hyp-llm-advisory",
                    "category": cls_res.primary_category,
                    "plugin_name": "llm_advisory",
                    "rationale": "; ".join(advisory[:3]),
                    "priority_score": 1.0,
                    "timeout_s": 0.0,
                }
            )

    # Iteration 1: run planned solver hypotheses
    results = _run_plugin_list(plugins_by_name, [h.plugin_name for h in strategy.hypotheses], ctx)
    iterations = 1
    all_artifacts = list(ctx.artifacts)

    # Iteration 2: iterative artifact peeling for nested archives / compressed executables / .git bundles
    if max_iterations >= 2 and strategy.peel_archives:
        with tempfile.TemporaryDirectory(prefix="ctf_peel_") as peel_tmp:
            extracted_files, extracted_git_dirs = extract_safe_intermediate_artifacts(
                ctx.artifacts, Path(peel_tmp)
            )
            if extracted_files or extracted_git_dirs:
                iterations = 2
                peeled_ctx = ChallengeContext(
                    files=extracted_files,
                    text=ctx.text,
                    url=ctx.url,
                    flag_pattern=ctx.flag_pattern,
                    flag_prefix=ctx.flag_prefix,
                    allow_network=ctx.allow_network,
                    extra={
                        **ctx.extra,
                        "git_dirs": list(ctx.extra.get("git_dirs", [])) + [str(g) for g in extracted_git_dirs],
                    },
                )
                for pfile in extracted_files:
                    try:
                        p_art, p_find = triage_file(pfile, matcher)
                        peeled_ctx.artifacts.append(p_art)
                        triage_findings.extend(p_find)
                    except OSError:
                        continue

                all_artifacts.extend(peeled_ctx.artifacts)
                peeled_cls = classify_challenge(peeled_ctx.text, peeled_ctx.artifacts, peeled_ctx.url)
                peeled_plan = plan_strategy(peeled_ctx, peeled_cls, candidate_plugins)
                results_by_name = {r.plugin_name: r for r in results}
                for hyp in peeled_plan.hypotheses:
                    plugin = plugins_by_name.get(hyp.plugin_name)
                    if plugin is None:
                        continue
                    try:
                        sub_res = plugin.run(peeled_ctx)
                    except Exception as exc:  # pragma: no cover
                        sub_res = PluginResult(
                            plugin_name=plugin.name,
                            category=plugin.category,
                            ran=True,
                            error=f"Iter2 {type(exc).__name__}: {exc}",
                        )
                    existing = results_by_name.get(plugin.name)
                    if existing is None:
                        results.append(sub_res)
                    else:
                        existing.ran = existing.ran or sub_res.ran
                        seen_pairs = {(f.title, f.detail) for f in existing.findings}
                        for nf in sub_res.findings:
                            if (nf.title, nf.detail) not in seen_pairs:
                                seen_pairs.add((nf.title, nf.detail))
                                existing.findings.append(nf)
                        for n in sub_res.notes:
                            if n not in existing.notes:
                                existing.notes.append(n)
                        if sub_res.error and not existing.error:
                            existing.error = sub_res.error

    # Result Verification & Confidence Scoring
    flags_found: list[str] = []
    seen_flags: set[str] = set()
    verified_flags: list[dict[str, Any]] = []
    seen_verified: set[tuple[str, str]] = set()
    all_findings = list(triage_findings)
    for res in results:
        all_findings.extend(res.findings)

    for finding in all_findings:
        if not finding.flag_candidate:
            continue
        ver = verify_flag_candidate(finding.flag_candidate, ctx.flag_prefix, finding)
        key = (ver["flag"], ver["evidence"])
        if key not in seen_verified:
            seen_verified.add(key)
            verified_flags.append(ver)
        if ver["verified"] and finding.flag_candidate not in seen_flags:
            seen_flags.add(finding.flag_candidate)
            flags_found.append(finding.flag_candidate)

    # Demote unverified raw triage/osint unknown-prefix hits if a known-prefix flag was recovered
    has_known_verified = any(
        v.get("verified")
        and (
            v["flag"].split("{", 1)[0].lower() in KNOWN_CTF_PREFIXES
            or (ctx.flag_prefix and v["flag"].split("{", 1)[0].lower() == ctx.flag_prefix.lower())
        )
        for v in verified_flags
    )
    if has_known_verified:
        has_caesar_inner = any(
            v.get("verified") and "caesar_inner" in v.get("evidence", "").lower()
            for v in verified_flags
        )
        for v in verified_flags:
            pfx_low = v["flag"].split("{", 1)[0].lower()
            if (
                v.get("verified")
                and v.get("plugin") in {"triage", "osint"}
                and (
                    has_caesar_inner
                    or (
                        pfx_low not in KNOWN_CTF_PREFIXES
                        and not (ctx.flag_prefix and pfx_low == ctx.flag_prefix.lower())
                    )
                )
            ):
                v["verified"] = False
                v["confidence_score"] = 0.15
                v["rejected_reason"] = "Superseded by verified known-prefix flag (likely undeciphered text)"
        flags_found = []
        seen_flags.clear()
        for v in verified_flags:
            if v.get("verified") and v["flag"] not in seen_flags:
                seen_flags.add(v["flag"])
                flags_found.append(v["flag"])

    verified_flags.sort(key=lambda v: (bool(v.get("verified")), v["confidence_score"]), reverse=True)

    # Knowledge Base Playbook Hints (respect blind benchmark mode to avoid contamination)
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

    # Re-classify using full discovered artifact set (original + peeled inner files)
    final_cls = classify_challenge(ctx.text, all_artifacts, ctx.url) if iterations >= 2 else cls_res
    classification = {
        "primary_category": final_cls.primary_category,
        "top_categories": final_cls.top_categories,
        "scores": final_cls.scores,
        "signals": final_cls.signals,
    }

    explanation = build_solution_explanation(
        classification, strategy_dicts, results, verified_flags, iterations
    )
    if llm_provider and llm_provider.is_enabled() and not ctx.extra.get("benchmark_blind"):
        llm_note = llm_provider.explain_trace({"classification": classification, "verified_flags": verified_flags[:5]})
        if llm_note:
            explanation += f" | LLM summary: {llm_note}"

    return RunReport(
        triage=ctx.artifacts,
        triage_findings=triage_findings,
        results=results,
        flags_found=flags_found,
        playbook_hints=playbook_hints,
        classification=classification,
        strategy=strategy_dicts,
        verified_flags=verified_flags[:25],
        iterations=iterations,
        explanation=explanation,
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
