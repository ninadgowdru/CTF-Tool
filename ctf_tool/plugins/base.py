"""Base interface for all CTF solver and analysis plugins."""

from __future__ import annotations

from abc import ABC, abstractmethod

from ctf_tool.core.models import ChallengeContext, PluginResult


class BasePlugin(ABC):
    """Abstract base class that all built-in and custom CTF plugins inherit from."""

    name: str = "base"
    category: str = "misc"  # crypto | forensics | rev | pwn | web | misc
    description: str = ""
    priority: int = 50  # Lower runs earlier

    @abstractmethod
    def applies_to(self, ctx: ChallengeContext) -> bool:
        """Return True if this plugin has relevant inputs to inspect."""

    @abstractmethod
    def run(self, ctx: ChallengeContext) -> PluginResult:
        """Execute plugin analysis against the ChallengeContext."""
