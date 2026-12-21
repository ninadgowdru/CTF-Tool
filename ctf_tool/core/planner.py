"""Strategy planner ordering CTF solving hypotheses from triage and classification signals."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ctf_tool.core.classifier import ClassificationResult
from ctf_tool.core.models import ChallengeContext
from ctf_tool.plugins.base import BasePlugin


@dataclass(slots=True)
class StrategyHypothesis:
    """Single prioritized solving hypothesis backed by a registered plugin."""

    id: str
    category: str
    plugin_name: str
    rationale: str
    priority_score: float
    timeout_s: float = 15.0

    def to_dict(self) -> dict[str, Any]:
        """Serialize hypothesis to JSON-friendly dictionary."""
        return {
            "id": self.id,
            "category": self.category,
            "plugin_name": self.plugin_name,
            "rationale": self.rationale,
            "priority_score": round(self.priority_score, 2),
            "timeout_s": self.timeout_s,
        }


@dataclass(slots=True)
class StrategyPlan:
    """Ordered solving plan covering primary, secondary, and fallback hypotheses."""

    primary_category: str
    top_categories: list[str]
    hypotheses: list[StrategyHypothesis] = field(default_factory=list)
    peel_archives: bool = False


def plan_strategy(
    ctx: ChallengeContext,
    classification: ClassificationResult,
    plugins: list[BasePlugin],
) -> StrategyPlan:
    """Build an ordered hypothesis plan combining classification rank with plugin applicability."""
    top_cats = classification.top_categories or [classification.primary_category]
    cat_rank_bonus = {cat: (30.0 - idx * 8.0) for idx, cat in enumerate(top_cats)}

    has_archive = any(
        any(
            tok in a.magic_type.lower()
            for tok in ("zip archive", "tar archive", "gzip archive", "xz archive", "bzip2 archive", "compressed")
        )
        or a.path.suffix.lower() in {".zip", ".tar", ".tgz", ".gz", ".xz"}
        or any(ext in a.path.name.lower() for ext in (".tar.", ".tgz", ".zip", ".xz"))
        for a in ctx.artifacts
    )

    hypotheses: list[StrategyHypothesis] = []
    for plugin in plugins:
        if not plugin.applies_to(ctx):
            continue
        pcat = plugin.category.lower()
        cat_score = classification.scores.get(pcat, 0.0)
        rank_bonus = cat_rank_bonus.get(pcat, 0.0)
        # Deterministic score: primary category -> secondary/tertiary -> base plugin priority inverse
        priority_score = rank_bonus + cat_score * 2.0 + max(0.0, (100.0 - plugin.priority) * 0.05)

        if pcat == classification.primary_category:
            rationale = f"Primary predicted category ({pcat}, score={cat_score:.1f})"
        elif pcat in top_cats:
            rationale = f"Top-3 candidate category ({pcat}, score={cat_score:.1f})"
        else:
            rationale = f"Supporting sweep ({pcat})"

        hypotheses.append(
            StrategyHypothesis(
                id=f"hyp-{plugin.name}",
                category=pcat,
                plugin_name=plugin.name,
                rationale=rationale,
                priority_score=priority_score,
            )
        )

    hypotheses.sort(key=lambda h: h.priority_score, reverse=True)
    return StrategyPlan(
        primary_category=classification.primary_category,
        top_categories=list(top_cats),
        hypotheses=hypotheses,
        peel_archives=has_archive,
    )
