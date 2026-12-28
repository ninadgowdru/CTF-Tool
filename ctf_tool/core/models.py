"""Core data models for the CTF triage and plugin framework."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from ctf_tool.core.flag import DEFAULT_FLAG_PATTERN


@dataclass(slots=True)
class Finding:
    """Single analytical finding or solved artifact produced by triage or a plugin."""

    plugin: str
    title: str
    detail: str
    confidence: str = "info"  # "high" | "medium" | "low" | "info"
    flag_candidate: str | None = None
    artifact_path: str | None = None
    data: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class FileArtifact:
    """Universal triage summary for a single input file."""

    path: Path
    size: int
    sha256: str
    md5: str
    magic_type: str
    entropy: float
    strings_preview: list[str] = field(default_factory=list)
    embedded_signatures: list[tuple[int, str]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-friendly dictionary."""
        return {
            "path": str(self.path),
            "size": self.size,
            "sha256": self.sha256,
            "md5": self.md5,
            "magic_type": self.magic_type,
            "entropy": round(self.entropy, 4),
            "strings_preview": self.strings_preview,
            "embedded_signatures": [
                {"offset": off, "signature": sig}
                for off, sig in self.embedded_signatures
            ],
            "metadata": self.metadata,
        }


@dataclass(slots=True)
class ChallengeContext:
    """Shared context passed to triage and all solver/analysis plugins."""

    files: list[Path] = field(default_factory=list)
    text: str | None = None
    url: str | None = None
    flag_pattern: str = DEFAULT_FLAG_PATTERN
    flag_prefix: str | None = None
    allow_network: bool = False
    artifacts: list[FileArtifact] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class PluginResult:
    """Execution result returned by an individual plugin."""

    plugin_name: str
    category: str
    ran: bool
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-friendly dictionary."""
        return {
            "plugin_name": self.plugin_name,
            "category": self.category,
            "ran": self.ran,
            "findings": [asdict(f) for f in self.findings],
            "notes": self.notes,
            "error": self.error,
        }


@dataclass(slots=True)
class RunReport:
    """Complete triage, planning, solver execution, verification, and explanation report."""

    triage: list[FileArtifact]
    triage_findings: list[Finding]
    results: list[PluginResult]
    flags_found: list[str]
    playbook_hints: list[dict[str, Any]] = field(default_factory=list)
    classification: dict[str, Any] = field(default_factory=dict)
    strategy: list[dict[str, Any]] = field(default_factory=list)
    verified_flags: list[dict[str, Any]] = field(default_factory=list)
    iterations: int = 1
    explanation: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize complete report to JSON-friendly dictionary."""
        return {
            "flags_found": self.flags_found,
            "verified_flags": self.verified_flags,
            "classification": self.classification,
            "strategy": self.strategy,
            "iterations": self.iterations,
            "explanation": self.explanation,
            "triage": [a.to_dict() for a in self.triage],
            "triage_findings": [asdict(f) for f in self.triage_findings],
            "results": [r.to_dict() for r in self.results],
            "playbook_hints": self.playbook_hints,
        }
