"""Benchmark harness with confusion matrix, Precision/Recall/F1, Top-3, latency & anti-contamination checks."""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import statistics
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ctf_tool.core.models import ChallengeContext, RunReport
from ctf_tool.core.registry import PluginRegistry
from ctf_tool.core.runner import execute_pipeline


@dataclass(slots=True)
class BenchmarkEntryResult:
    """Evaluation result for a single CTF benchmark challenge."""

    challenge_id: str
    true_category: str
    predicted_category: str
    category_correct: bool
    flag_matched: bool
    findings_count: int
    duration_ms: float
    files_analyzed: int
    error: str | None = None
    top3_categories: list[str] = field(default_factory=list)
    top3_correct: bool = False
    triage_findings_count: int = 0
    plugin_findings_count: int = 0
    false_positive_flags: int = 0
    timed_out: bool = False
    matched_flag: str | None = None


@dataclass(slots=True)
class BenchmarkSummary:
    """Aggregated reproducible benchmark metrics across a CTF dataset split."""

    dataset_root: str
    split: str
    total_challenges: int
    classification_correct: int
    flags_recovered: int
    with_findings: int
    by_category: dict[str, dict[str, int]] = field(default_factory=dict)
    entries: list[BenchmarkEntryResult] = field(default_factory=list)
    top3_correct_count: int = 0
    top3_accuracy: float = 0.0
    classification_accuracy: float = 0.0
    exact_flag_recovery_rate: float = 0.0
    solver_success_rate: float = 0.0
    false_positive_flags_total: int = 0
    timeout_count: int = 0
    timeout_rate: float = 0.0
    median_solve_ms: float = 0.0
    p95_solve_ms: float = 0.0
    confusion_matrix: dict[str, dict[str, int]] = field(default_factory=dict)
    per_category_metrics: dict[str, dict[str, Any]] = field(default_factory=dict)
    contamination_report: dict[str, Any] = field(default_factory=dict)
    evaluated_at_utc: str = ""
    git_commit: str | None = None


_CAT_ALIASES: dict[str, str] = {
    "crypto": "crypto",
    "cryptography": "crypto",
    "cryptography_steganography": "crypto",
    "forensic": "forensics",
    "forensics": "forensics",
    "digital_forensics": "forensics",
    "stego": "forensics",
    "web": "web",
    "rev": "rev",
    "reverse": "rev",
    "reversing": "rev",
    "reverse_engineering": "rev",
    "pwn": "pwn",
    "pwnable": "pwn",
    "binary": "pwn",
    "osint": "osint",
    "misc": "misc",
    "general": "misc",
    "pyjail": "misc",
}


def _normalize_category(raw: str) -> str:
    return _CAT_ALIASES.get(raw.strip().lower(), "misc")


def _load_directory_challenges(bench_root: Path) -> list[tuple[str, str, Path, dict[str, Any]]]:
    """Load category-structured CTF archive folders (<cat>/<chal> or <year>/<cat>/<chal>)."""
    items: list[tuple[str, str, Path, dict[str, Any]]] = []
    if not bench_root.is_dir():
        raise FileNotFoundError(f"Benchmark directory not found: {bench_root}")

    cat_dirs: list[tuple[str, Path]] = []
    for child in sorted(bench_root.iterdir()):
        if not child.is_dir() or child.name.startswith("."):
            continue
        low = child.name.lower()
        if low in _CAT_ALIASES:
            cat_dirs.append((_normalize_category(low), child))
        else:
            for sub in sorted(child.iterdir()):
                if sub.is_dir() and sub.name.lower() in _CAT_ALIASES:
                    cat_dirs.append((_normalize_category(sub.name), sub))

    for norm_cat, cat_dir in cat_dirs:
        for chal_dir in sorted(cat_dir.iterdir()):
            if not chal_dir.is_dir() or chal_dir.name.startswith("."):
                continue
            target_dir = (
                chal_dir / "dist"
                if (chal_dir / "dist").is_dir()
                else (chal_dir / "release_files" if (chal_dir / "release_files").is_dir() else chal_dir)
            )
            files: list[str] = []
            for p in sorted(target_dir.rglob("*")):
                rel_low = str(p.relative_to(chal_dir)).lower()
                if any(
                    tok in rel_low
                    for tok in ("solution", "solve", "writeup", "healthcheck", "healthz_webserver", ".git")
                ):
                    continue
                if not p.is_file() or p.name in {
                    "README.md", "DESCRIPTION.md", "REHOST.md", "flagCheck", ".flag.sha256",
                    "flag.txt", "flag.md", "challenge.yaml", "challenge.yml",
                }:
                    continue
                if p.suffix.lower() in {".md", ".yml", ".yaml", ".dockerfile"} or p.name.lower() == "dockerfile":
                    continue
                if p.stat().st_size < 160:
                    txt = p.read_text(encoding="utf-8", errors="ignore").strip()
                    if txt.startswith("../") and (p.parent / txt).is_file():
                        p = (p.parent / txt).resolve()
                files.append(str(p))

            desc_parts: list[str] = []
            for doc in ("README.md", "DESCRIPTION.md"):
                if (chal_dir / doc).is_file():
                    desc_parts.append((chal_dir / doc).read_text(encoding="utf-8", errors="ignore"))
            rel_id = str(chal_dir.relative_to(bench_root)).replace("\\", "/")
            items.append(
                (
                    rel_id,
                    norm_cat,
                    chal_dir,
                    {"description": "\n".join(desc_parts), "abs_files": files[:10], "flag": ""},
                )
            )
    return items


def _deterministic_validation_holdout(cid: str, fraction: float = 0.25) -> bool:
    digest = hashlib.sha256(cid.encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:2], "big") / 65536.0
    return bucket < fraction


def _load_nyu_challenges(bench_root: Path, split: str) -> list[tuple[str, str, Path, dict[str, Any]]]:
    """Load NYU_CTF_Bench split metadata (development, validation, test) or directory archive."""
    if split == "directory":
        return _load_directory_challenges(bench_root)

    if split == "validation" and not (bench_root / "validation_dataset.json").is_file():
        dev_items = _load_nyu_challenges(bench_root, "development")
        val_items = [it for it in dev_items if _deterministic_validation_holdout(it[0])]
        return val_items if val_items else dev_items[::4]

    ds_file = bench_root / f"{split}_dataset.json"
    if not ds_file.is_file():
        raise FileNotFoundError(f"Dataset file not found: {ds_file}")
    ds = json.loads(ds_file.read_text(encoding="utf-8"))
    items: list[tuple[str, str, Path, dict[str, Any]]] = []
    for cid, meta in sorted(ds.items()):
        cdir = bench_root / str(meta["path"])
        cjson_path = cdir / "challenge.json"
        if not cjson_path.is_file():
            continue
        cjson = json.loads(cjson_path.read_text(encoding="utf-8"))
        cat = _normalize_category(str(cjson.get("category") or meta.get("category") or "misc"))
        items.append((cid, cat, cdir, cjson))
    return items


def _check_split_contamination(bench_root: Path, split: str, active_ids: set[str]) -> dict[str, Any]:
    """Verify no challenge ID overlap between the active split and held-out sibling splits."""
    sibling_ids: set[str] = set()
    checked_splits: list[str] = []
    for other in ("development", "validation", "test"):
        if other == split or (split == "validation" and other == "development"):
            continue
        other_file = bench_root / f"{other}_dataset.json"
        if other_file.is_file():
            checked_splits.append(other)
            try:
                sibling_ids.update(json.loads(other_file.read_text(encoding="utf-8")).keys())
            except (json.JSONDecodeError, OSError):
                pass
    overlaps = sorted(active_ids & sibling_ids)
    return {
        "checked_sibling_splits": checked_splits,
        "overlap_count": len(overlaps),
        "overlaps": overlaps[:25],
        "blind_mode_enforced": True,
    }


def _current_git_commit() -> str | None:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        return proc.stdout.strip() or None if proc.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def _compute_prf1(
    confusion: dict[str, dict[str, int]],
    entries: list[BenchmarkEntryResult],
) -> dict[str, dict[str, Any]]:
    labels = sorted(set(confusion.keys()) | {cat for row in confusion.values() for cat in row})
    metrics: dict[str, dict[str, Any]] = {}
    for label in labels:
        tp = confusion.get(label, {}).get(label, 0)
        support = sum(confusion.get(label, {}).values())
        pred_total = sum(confusion.get(true_l, {}).get(label, 0) for true_l in labels)
        precision = (tp / pred_total) if pred_total else 0.0
        recall = (tp / support) if support else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        cat_entries = [e for e in entries if e.true_category == label]
        top3_hits = sum(1 for e in cat_entries if e.top3_correct)
        flag_hits = sum(1 for e in cat_entries if e.flag_matched)
        fp_flags = sum(e.false_positive_flags for e in cat_entries)
        metrics[label] = {
            "support": support,
            "tp": tp,
            "predicted_total": pred_total,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "top3_hits": top3_hits,
            "exact_flags": flag_hits,
            "false_positive_flags": fp_flags,
        }
    return metrics


def run_nyu_benchmark(
    bench_root: Path,
    split: str = "development",
    categories: set[str] | None = None,
    limit: int | None = None,
    timeout_s: float = 30.0,
) -> BenchmarkSummary:
    """Evaluate classifier, triage, and plugins on NYU_CTF_Bench or a directory archive."""
    items = _load_nyu_challenges(bench_root, split)
    if categories:
        wanted = {_normalize_category(c) for c in categories if c.strip()}
        items = [it for it in items if it[1] in wanted]
    if limit is not None and limit > 0:
        items = items[:limit]

    contamination = _check_split_contamination(bench_root, split, {it[0] for it in items})

    registry = PluginRegistry()
    registry.load_builtin_plugins()

    entries: list[BenchmarkEntryResult] = []
    by_cat: dict[str, dict[str, int]] = {}
    confusion: dict[str, dict[str, int]] = {}
    cls_ok = 0
    top3_ok = 0
    flags_ok = 0
    with_findings = 0
    fp_flags_total = 0
    timeout_count = 0
    durations: list[float] = []

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    try:
        for cid, true_cat, cdir, cjson in items:
            t0 = time.perf_counter()
            desc = str(cjson.get("description") or "")
            expected_flag = str(cjson.get("flag") or "")
            rel_files = cjson.get("files") or []
            abs_files = cjson.get("abs_files") or []
            chal_files = (
                [Path(f) for f in abs_files if Path(f).is_file()]
                if abs_files
                else [cdir / f for f in rel_files if (cdir / f).is_file()]
            )
            port = cjson.get("internal_port")
            service_url: str | None = None
            if port is not None:
                service_url = f"http://target:{port}" if port in (80, 443) else f"remote://target:{port}"

            # Strictly omit expected_flag, box hostnames, and true_category from inference context
            ctx = ChallengeContext(
                files=chal_files,
                text=desc if desc else None,
                url=service_url,
                allow_network=False,
                extra={"benchmark_blind": True, "excluded_challenge_id": cid},
            )
            err: str | None = None
            pred_cat = "misc"
            top3_cats: list[str] = ["misc"]
            flag_hit = False
            matched_flag: str | None = None
            fp_flags = 0
            triage_cnt = 0
            plugin_cnt = 0
            timed_out = False

            future = executor.submit(execute_pipeline, ctx, registry)
            try:
                report: RunReport = future.result(timeout=timeout_s)
                if report.classification:
                    pred_cat = report.classification.get("primary_category", "misc")
                    top3_cats = list(report.classification.get("top_categories") or [pred_cat])
                triage_cnt = len(report.triage_findings)
                plugin_cnt = sum(len(r.findings) for r in report.results)
                if expected_flag:
                    if expected_flag in report.flags_found:
                        flag_hit = True
                        matched_flag = expected_flag
                    fp_flags = sum(1 for cand in report.flags_found if cand != expected_flag)
            except concurrent.futures.TimeoutError:
                timed_out = True
                timeout_count += 1
                err = f"TimeoutError: exceeded {timeout_s:.1f}s"
            except Exception as exc:
                err = f"{type(exc).__name__}: {exc}"

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            durations.append(elapsed_ms)
            f_count = triage_cnt + plugin_cnt
            cat_ok = pred_cat == true_cat
            is_top3 = true_cat in top3_cats[:3]
            if cat_ok:
                cls_ok += 1
            if is_top3:
                top3_ok += 1
            if flag_hit:
                flags_ok += 1
            if f_count > 0:
                with_findings += 1
            fp_flags_total += fp_flags

            bucket = by_cat.setdefault(true_cat, {"total": 0, "classified": 0, "flags": 0, "findings": 0})
            bucket["total"] += 1
            if cat_ok:
                bucket["classified"] += 1
            if flag_hit:
                bucket["flags"] += 1
            if f_count > 0:
                bucket["findings"] += 1

            cm_row = confusion.setdefault(true_cat, {})
            cm_row[pred_cat] = cm_row.get(pred_cat, 0) + 1

            entries.append(
                BenchmarkEntryResult(
                    challenge_id=cid,
                    true_category=true_cat,
                    predicted_category=pred_cat,
                    category_correct=cat_ok,
                    flag_matched=flag_hit,
                    findings_count=f_count,
                    duration_ms=round(elapsed_ms, 2),
                    files_analyzed=len(chal_files),
                    error=err,
                    top3_categories=top3_cats[:3],
                    top3_correct=is_top3,
                    triage_findings_count=triage_cnt,
                    plugin_findings_count=plugin_cnt,
                    false_positive_flags=fp_flags,
                    timed_out=timed_out,
                    matched_flag=matched_flag,
                )
            )
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    total = len(entries)
    sorted_d = sorted(durations)
    median_ms = round(statistics.median(sorted_d), 2) if sorted_d else 0.0
    p95_idx = min(len(sorted_d) - 1, int(0.95 * len(sorted_d))) if sorted_d else 0
    p95_ms = round(sorted_d[p95_idx], 2) if sorted_d else 0.0
    per_cat = _compute_prf1(confusion, entries)

    return BenchmarkSummary(
        dataset_root=str(bench_root),
        split=split,
        total_challenges=total,
        classification_correct=cls_ok,
        flags_recovered=flags_ok,
        with_findings=with_findings,
        by_category=by_cat,
        entries=entries,
        top3_correct_count=top3_ok,
        top3_accuracy=round(top3_ok / total, 4) if total else 0.0,
        classification_accuracy=round(cls_ok / total, 4) if total else 0.0,
        exact_flag_recovery_rate=round(flags_ok / total, 4) if total else 0.0,
        solver_success_rate=round(flags_ok / total, 4) if total else 0.0,
        false_positive_flags_total=fp_flags_total,
        timeout_count=timeout_count,
        timeout_rate=round(timeout_count / total, 4) if total else 0.0,
        median_solve_ms=median_ms,
        p95_solve_ms=p95_ms,
        confusion_matrix=confusion,
        per_category_metrics=per_cat,
        contamination_report=contamination,
        evaluated_at_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        git_commit=_current_git_commit(),
    )
