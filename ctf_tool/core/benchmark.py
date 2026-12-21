"""Benchmark harness for evaluating ctf-tool against NYU_CTF_Bench and local challenge datasets."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ctf_tool.core.models import ChallengeContext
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


@dataclass(slots=True)
class BenchmarkSummary:
    """Aggregated benchmark metrics across a CTF dataset split."""

    dataset_root: str
    split: str
    total_challenges: int
    classification_correct: int
    flags_recovered: int
    with_findings: int
    by_category: dict[str, dict[str, int]] = field(default_factory=dict)
    entries: list[BenchmarkEntryResult] = field(default_factory=list)


_CAT_ALIASES: dict[str, str] = {
    "crypto": "crypto",
    "cryptography": "crypto",
    "forensic": "forensics",
    "forensics": "forensics",
    "web": "web",
    "rev": "rev",
    "reverse": "rev",
    "reversing": "rev",
    "pwn": "pwn",
    "pwnable": "pwn",
    "binary": "pwn",
    "osint": "osint",
    "misc": "misc",
    "general": "misc",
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
            target_dir = chal_dir / "release_files" if (chal_dir / "release_files").is_dir() else chal_dir
            files: list[str] = []
            for p in sorted(target_dir.rglob("*")):
                if not p.is_file() or p.name in {"README.md", "DESCRIPTION.md", "REHOST.md", "flagCheck", ".flag.sha256"}:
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


def _load_nyu_challenges(bench_root: Path, split: str) -> list[tuple[str, str, Path, dict[str, Any]]]:
    """Load NYU_CTF_Bench split metadata or generic directory archive."""
    if split == "directory":
        return _load_directory_challenges(bench_root)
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


def run_nyu_benchmark(
    bench_root: Path,
    split: str = "development",
    categories: set[str] | None = None,
    limit: int | None = None,
) -> BenchmarkSummary:
    """Evaluate ctf-tool's classifier, triage, and plugins on an NYU_CTF_Bench split."""
    items = _load_nyu_challenges(bench_root, split)
    if categories:
        wanted = {c.strip().lower() for c in categories if c.strip()}
        items = [it for it in items if it[1] in wanted]
    if limit is not None and limit > 0:
        items = items[:limit]

    registry = PluginRegistry()
    registry.load_builtin_plugins()

    entries: list[BenchmarkEntryResult] = []
    by_cat: dict[str, dict[str, int]] = {}
    cls_ok = 0
    flags_ok = 0
    with_findings = 0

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

        ctx = ChallengeContext(
            files=chal_files,
            text=desc if desc else None,
            url=service_url,
            allow_network=False,
        )
        err: str | None = None
        pred_cat = "misc"
        flag_hit = False
        f_count = 0

        try:
            report = execute_pipeline(ctx, registry)
            pred_cat = report.classification.get("primary_category", "misc") if report.classification else "misc"
            f_count = len(report.triage_findings) + sum(len(r.findings) for r in report.results)
            if expected_flag and expected_flag in report.flags_found:
                flag_hit = True
        except Exception as exc:
            err = f"{type(exc).__name__}: {exc}"

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        cat_ok = pred_cat == true_cat
        if cat_ok:
            cls_ok += 1
        if flag_hit:
            flags_ok += 1
        if f_count > 0:
            with_findings += 1

        bucket = by_cat.setdefault(true_cat, {"total": 0, "classified": 0, "flags": 0, "findings": 0})
        bucket["total"] += 1
        if cat_ok:
            bucket["classified"] += 1
        if flag_hit:
            bucket["flags"] += 1
        if f_count > 0:
            bucket["findings"] += 1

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
            )
        )

    return BenchmarkSummary(
        dataset_root=str(bench_root),
        split=split,
        total_challenges=len(entries),
        classification_correct=cls_ok,
        flags_recovered=flags_ok,
        with_findings=with_findings,
        by_category=by_cat,
        entries=entries,
    )
