"""Command-line interface for ctf-tool."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from ctf_tool import __version__
from ctf_tool.core.benchmark import run_nyu_benchmark
from ctf_tool.core.flag import DEFAULT_FLAG_PATTERN, FlagMatcher
from ctf_tool.core.kb import (
    ADDITIONAL_CORPUS_REPOS,
    DEFAULT_KB_PATH,
    RECOMMENDED_WRITEUP_REPOS,
    WriteupKB,
    fetch_ctftime_recent_events,
    sync_github_writeup_repo,
)
from ctf_tool.core.models import ChallengeContext, Finding, RunReport
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.runner import execute_pipeline, expand_input_paths
from ctf_tool.plugins.crypto import decode_pipeline
from ctf_tool.ui import start_ui_server


def _build_registry(plugin_dir: str | None) -> PluginRegistry:
    registry = PluginRegistry()
    registry.load_builtin_plugins()
    if plugin_dir:
        registry.load_external_dir(Path(plugin_dir))
    return registry


def _format_finding(f: Finding) -> str:
    badge = f"[{f.confidence.upper()}]"
    flag_part = f" -> FLAG: {f.flag_candidate}" if f.flag_candidate else ""
    return f"  {badge:8s} {f.title}: {f.detail}{flag_part}"


def _print_report(report: RunReport) -> None:
    print("=== CTF-Tool Analysis Report ===")
    if report.flags_found:
        print("\n[!] Potential Flags Found:")
        for flag in report.flags_found:
            print(f"  * {flag}")
    else:
        print("\n[-] No direct flag pattern matched automatically.")

    if report.classification:
        prim = report.classification.get("primary_category", "unknown")
        top3 = report.classification.get("top_categories", [])
        scores = report.classification.get("scores", {})
        top = ", ".join(
            f"{k}={v:.1f}"
            for k, v in sorted(scores.items(), key=lambda item: item[1], reverse=True)
            if v > 0
        )
        print(f"\n=== Challenge Classification ===")
        print(f"  predicted: {prim.upper()} (top-3: {', '.join(top3)})" + (f" [{top}]" if top else ""))

    if report.strategy:
        print(f"\n=== Strategy Plan (iterations={report.iterations}) ===")
        for hyp in report.strategy[:5]:
            print(f"  - {hyp['plugin_name']:10s} | score={hyp['priority_score']} | {hyp['rationale']}")

    if report.verified_flags:
        print("\n=== Flag Verification Summary ===")
        for vf in report.verified_flags[:8]:
            status = "VERIFIED" if vf.get("verified") else "REJECTED"
            print(f"  [{status:8s} conf={vf['confidence_score']:.2f}] {vf['flag']} ({vf['plugin']}: {vf['evidence']})")

    if report.triage:
        print("\n=== File Triage ===")
        for art in report.triage:
            print(
                f"  {art.path.name} | {art.size} bytes | {art.magic_type} | "
                f"entropy={art.entropy:.2f} | sha256={art.sha256[:16]}..."
            )
            if art.embedded_signatures:
                sigs = ", ".join(f"{s}@0x{o:x}" for o, s in art.embedded_signatures[:6])
                print(f"    embedded: {sigs}")
            if "zip_entries" in art.metadata:
                entries = art.metadata["zip_entries"]
                print(f"    zip entries ({len(entries)}): " + ", ".join(e["name"] for e in entries[:8]))

    if report.triage_findings:
        print("\n=== Triage Findings ===")
        for f in report.triage_findings:
            print(_format_finding(f))

    print("\n=== Plugin Results ===")
    for res in report.results:
        status = "RAN" if res.ran else "SKIPPED"
        print(f"[{res.category.upper()}] {res.plugin_name} ({status})")
        if res.error:
            print(f"  [ERROR] {res.error}")
        for note in res.notes:
            print(f"  (note) {note}")
        for f in res.findings:
            print(_format_finding(f))

    if report.playbook_hints:
        print("\n=== Writeup Playbook Hints ===")
        for hint in report.playbook_hints:
            print(f"  [{hint['category'].upper()}] {hint['title']}: {hint['summary']}")
            for step in hint["next_steps"]:
                print(f"      -> {step}")


def _cmd_analyze(args: argparse.Namespace) -> int:
    registry = _build_registry(args.plugin_dir)
    files = expand_input_paths(args.files)
    if not files and not args.text and not args.url and not args.domain and not args.handle and not args.git_dir:
        print("Error: provide at least one file, --text, --url, --domain, --handle, or --git-dir.", file=sys.stderr)
        return 2

    extra: dict[str, object] = {}
    if args.domain:
        extra["osint_domain"] = args.domain
    if args.handle:
        extra["osint_handle"] = args.handle
    if args.git_dir:
        extra["git_dirs"] = args.git_dir
    if args.carve_dir:
        extra["carve_dir"] = args.carve_dir

    ctx = ChallengeContext(
        files=files,
        text=args.text,
        url=args.url,
        flag_pattern=args.flag_regex,
        flag_prefix=args.flag_prefix,
        allow_network=args.allow_network,
        extra=extra,
    )
    categories = (
        {c.strip().lower() for c in args.categories.split(",") if c.strip()}
        if args.categories
        else None
    )
    report = execute_pipeline(ctx, registry, categories=categories)

    payload = json.dumps(report.to_dict(), indent=2)
    if args.output:
        Path(args.output).write_text(payload, encoding="utf-8")
    if args.json:
        print(payload)
    else:
        _print_report(report)
    return 0


def _cmd_decode(args: argparse.Namespace) -> int:
    raw_path = Path(args.target)
    text = raw_path.read_text(encoding="utf-8", errors="ignore") if raw_path.is_file() else args.target
    matcher = FlagMatcher(args.flag_regex, args.flag_prefix)
    hits = decode_pipeline(text.strip(), matcher)
    if not hits:
        print("No high-signal decodings found.")
        return 0
    for hit in hits:
        flag_note = f" [FLAG: {', '.join(hit.flags)}]" if hit.flags else ""
        print(f"[{' -> '.join(hit.chain)}] {hit.value}{flag_note}")
    return 0


def _cmd_list_plugins(args: argparse.Namespace) -> int:
    registry = _build_registry(args.plugin_dir)
    print("Registered plugins:")
    for plugin in registry.all():
        print(
            f"  - {plugin.name:12s} (category={plugin.category:9s}, priority={plugin.priority}) "
            f": {plugin.description}"
        )
    return 0


def _cmd_kb_ingest(args: argparse.Namespace) -> int:
    kb = WriteupKB(Path(args.kb_path))
    count = kb.ingest_directory(Path(args.directory), event_name=args.event)
    print(f"Indexed {count} writeup files into {kb.db_path}")
    return 0


def _cmd_kb_search(args: argparse.Namespace) -> int:
    kb = WriteupKB(Path(args.kb_path))
    hits = kb.search(args.query, limit=args.limit)
    if not hits:
        print("No matching playbook cards or indexed writeups found.")
        return 0
    for h in hits:
        tools_part = f" | tools: {h['tools']}" if h["tools"] else ""
        print(f"[{h['category'].upper()}] {h['title']} ({h['event']}{tools_part})")
        print(f"  {h['snippet']}")
        print(f"  source: {h['source']}")
    return 0


def _cmd_kb_stats(args: argparse.Namespace) -> int:
    kb = WriteupKB(Path(args.kb_path))
    st = kb.stats()
    print(json.dumps(st, indent=2))
    return 0


def _cmd_kb_ctftime(args: argparse.Namespace) -> int:
    if not args.allow_network:
        print("Pass --allow-network to query https://ctftime.org/api/v1/events/.", file=sys.stderr)
        return 2
    events = fetch_ctftime_recent_events(limit=args.limit)
    print(json.dumps(events, indent=2))
    return 0


def _cmd_kb_sync_github(args: argparse.Namespace) -> int:
    if not args.allow_network:
        print("Pass --allow-network to clone/download GitHub writeup repositories.", file=sys.stderr)
        return 2
    repos: list[str] = list(args.repos)
    if args.recommended:
        repos.extend(RECOMMENDED_WRITEUP_REPOS)
    if args.extra_corpus:
        repos.extend(ADDITIONAL_CORPUS_REPOS)
    if not repos:
        print("Specify owner/repo arguments, --recommended, or --extra-corpus.", file=sys.stderr)
        return 2
    kb = WriteupKB(Path(args.kb_path))
    total = 0
    for slug in repos:
        count = sync_github_writeup_repo(slug, kb)
        total += count
        print(f"Synced {slug}: {count} writeup files indexed")
    print(f"Total indexed in run: {total} -> {kb.db_path}")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    categories = (
        {c.strip().lower() for c in args.categories.split(",") if c.strip()}
        if args.categories
        else None
    )
    summary = run_nyu_benchmark(
        Path(args.path),
        split=args.split,
        categories=categories,
        limit=args.limit,
        timeout_s=args.timeout,
    )
    payload = asdict(summary)
    if args.output:
        Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    total = summary.total_challenges
    cls_pct = summary.classification_accuracy * 100.0
    top3_pct = summary.top3_accuracy * 100.0
    solve_pct = summary.solver_success_rate * 100.0
    print(f"=== CTF-Tool Benchmark Evaluation ({summary.split}) ===")
    print(f"Total challenges:          {total}")
    print(f"Top-1 classification:      {summary.classification_correct}/{total} ({cls_pct:.1f}%)")
    print(f"Top-3 classification:      {summary.top3_correct_count}/{total} ({top3_pct:.1f}%)")
    print(f"Exact flag recovery:       {summary.flags_recovered}/{total} ({solve_pct:.1f}%)")
    print(f"Challenges w/ findings:    {summary.with_findings}/{total} (triage/audit only; not counted as solved)")
    print(f"False-positive flag cands: {summary.false_positive_flags_total}")
    print(f"Median / p95 solve time:   {summary.median_solve_ms:.1f} ms / {summary.p95_solve_ms:.1f} ms | Timeouts: {summary.timeout_count}")
    if summary.contamination_report.get("overlap_count"):
        print(f"[WARN] Split contamination detected: {summary.contamination_report['overlaps']}")

    print("\nPer-category Precision / Recall / F1 / Solve:")
    for cat, pm in sorted(summary.per_category_metrics.items()):
        print(
            f"  {cat:10s} | n={pm['support']:2d} | P={pm['precision']:.2f} R={pm['recall']:.2f} "
            f"F1={pm['f1']:.2f} | top3={pm['top3_hits']:2d} | solved={pm['exact_flags']:2d} | fp={pm['false_positive_flags']:2d}"
        )

    if summary.confusion_matrix:
        cols = sorted({c for r in summary.confusion_matrix.values() for c in r} | set(summary.confusion_matrix.keys()))
        print("\nConfusion Matrix (rows=true, cols=pred):")
        print("  " + f"{'true/pred':10s} " + " ".join(f"{c[:6]:>6s}" for c in cols))
        for t_cat in cols:
            row = summary.confusion_matrix.get(t_cat, {})
            print("  " + f"{t_cat[:10]:10s} " + " ".join(f"{row.get(c, 0):6d}" for c in cols))

    misses = [e for e in summary.entries if not e.category_correct]
    if misses:
        print(f"\nMisclassified ({len(misses)}):")
        for e in misses[:20]:
            print(f"  {e.challenge_id}: true={e.true_category} -> pred={e.predicted_category} top3={e.top3_categories} (files={e.files_analyzed})")
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    start_ui_server(
        host=args.host,
        port=args.port,
        plugin_dir=args.plugin_dir,
        kb_path=Path(args.kb_path),
        open_browser=args.open,
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Create the root CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ctf-tool",
        description="Modular Jeopardy CTF triage and analysis CLI framework",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Run universal triage and category plugins")
    p_analyze.add_argument("files", nargs="*", help="Challenge files or directories")
    p_analyze.add_argument("-t", "--text", help="Inline challenge text, ciphertext, or token")
    p_analyze.add_argument("-u", "--url", help="Challenge URL (requires --allow-network for GET)")
    p_analyze.add_argument(
        "--flag-regex",
        default=DEFAULT_FLAG_PATTERN,
        help="Custom regex for flag matching",
    )
    p_analyze.add_argument("--flag-prefix", help="Expected flag prefix (e.g. CTF, picoCTF)")
    p_analyze.add_argument(
        "-c",
        "--categories",
        help="Comma-separated categories to run (crypto,osint,forensics,web,rev,pwn,misc)",
    )
    p_analyze.add_argument("--domain", help="Target domain for passive OSINT (with --allow-network)")
    p_analyze.add_argument("--handle", help="Target username/handle for OSINT lookups (with --allow-network)")
    p_analyze.add_argument("--git-dir", action="append", help="Local repo/directory containing .git history to inspect")
    p_analyze.add_argument("--carve-dir", help="Optional directory to write carved embedded files (ZIP/PNG)")
    p_analyze.add_argument("--plugin-dir", help="Directory containing custom BasePlugin modules")
    p_analyze.add_argument(
        "--allow-network",
        action="store_true",
        help="Allow passive HTTP GET inspection for --url",
    )
    p_analyze.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    p_analyze.add_argument("-o", "--output", help="Write JSON report to file path")
    p_analyze.set_defaults(func=_cmd_analyze)

    p_decode = sub.add_parser("decode", help="Quick recursive encoding/cipher decoder")
    p_decode.add_argument("target", help="Encoded string or path to text file")
    p_decode.add_argument("--flag-regex", default=DEFAULT_FLAG_PATTERN)
    p_decode.add_argument("--flag-prefix")
    p_decode.set_defaults(func=_cmd_decode)

    p_list = sub.add_parser("list-plugins", help="List available built-in and custom plugins")
    p_list.add_argument("--plugin-dir", help="Optional custom plugin directory")
    p_list.set_defaults(func=_cmd_list_plugins)

    p_kb = sub.add_parser("kb", help="Manage and search the post-CTF writeup knowledge base")
    kb_sub = p_kb.add_subparsers(dest="kb_command", required=True)

    p_kb_ingest = kb_sub.add_parser("ingest", help="Index a local directory of Markdown/text writeups")
    p_kb_ingest.add_argument("directory", help="Path to cloned writeups repo or folder")
    p_kb_ingest.add_argument("--event", help="Optional CTF event name override")
    p_kb_ingest.add_argument("--kb-path", default=str(DEFAULT_KB_PATH))
    p_kb_ingest.set_defaults(func=_cmd_kb_ingest)

    p_kb_search = kb_sub.add_parser("search", help="Search curated playbook and indexed writeups")
    p_kb_search.add_argument("query", help="Search keywords (e.g. 'rsa wiener', 'png ihdr')")
    p_kb_search.add_argument("--limit", type=int, default=10)
    p_kb_search.add_argument("--kb-path", default=str(DEFAULT_KB_PATH))
    p_kb_search.set_defaults(func=_cmd_kb_search)

    p_kb_stats = kb_sub.add_parser("stats", help="Show knowledge base statistics")
    p_kb_stats.add_argument("--kb-path", default=str(DEFAULT_KB_PATH))
    p_kb_stats.set_defaults(func=_cmd_kb_stats)

    p_kb_ctf = kb_sub.add_parser("ctftime-events", help="Fetch recent events via CTFtime v1 API")
    p_kb_ctf.add_argument("--limit", type=int, default=15)
    p_kb_ctf.add_argument("--allow-network", action="store_true")
    p_kb_ctf.set_defaults(func=_cmd_kb_ctftime)

    p_kb_sync = kb_sub.add_parser("sync-github", help="Clone/fetch public GitHub CTF writeup repos into KB")
    p_kb_sync.add_argument("repos", nargs="*", help="GitHub owner/repo slugs (e.g. p4-team/ctf)")
    p_kb_sync.add_argument("--recommended", action="store_true", help="Sync built-in list of major CTF writeup archives")
    p_kb_sync.add_argument("--extra-corpus", action="store_true", help="Sync DEF CON/WolvCTF/SniperOJ/BloodCode/Septyem/CUCTF corpus repos")
    p_kb_sync.add_argument("--kb-path", default=str(DEFAULT_KB_PATH))
    p_kb_sync.add_argument("--allow-network", action="store_true")
    p_kb_sync.set_defaults(func=_cmd_kb_sync_github)

    p_bench = sub.add_parser("benchmark", help="Evaluate classifier, triage, and plugins on NYU_CTF_Bench or directory archives")
    p_bench.add_argument("path", help="Local path to NYU_CTF_Bench or category-structured archive")
    p_bench.add_argument("--split", default="development", choices=["development", "validation", "test", "directory"], help="Dataset format/split")
    p_bench.add_argument("--timeout", type=float, default=30.0, help="Per-challenge timeout in seconds")
    p_bench.add_argument("-c", "--categories", help="Comma-separated category filter")
    p_bench.add_argument("--limit", type=int, help="Maximum challenges to evaluate")
    p_bench.add_argument("--json", action="store_true", help="Print full JSON summary to stdout")
    p_bench.add_argument("-o", "--output", help="Write full JSON summary to file path")
    p_bench.set_defaults(func=_cmd_benchmark)

    p_ui = sub.add_parser("ui", help="Launch local Web UI workbench for uploading files and inspecting flags")
    p_ui.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    p_ui.add_argument("--port", type=int, default=8765, help="Port to listen on (default: 8765)")
    p_ui.add_argument("--open", action="store_true", help="Automatically open default browser")
    p_ui.add_argument("--plugin-dir", help="Optional custom plugin directory")
    p_ui.add_argument("--kb-path", default=str(DEFAULT_KB_PATH), help="SQLite writeup KB path")
    p_ui.set_defaults(func=_cmd_ui)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
