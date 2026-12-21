"""Plugin discovery and registration for built-in and external plugins."""

from __future__ import annotations

import importlib.util
import inspect
from pathlib import Path

from ctf_tool.plugins.base import BasePlugin


class PluginRegistry:
    """Manages registered plugins and loads custom plugin modules from disk."""

    def __init__(self) -> None:
        self._plugins: dict[str, BasePlugin] = {}

    def register(self, plugin: BasePlugin) -> None:
        """Register a plugin instance by its unique name."""
        self._plugins[plugin.name] = plugin

    def all(self) -> list[BasePlugin]:
        """Return all registered plugins ordered by priority then name."""
        return sorted(self._plugins.values(), key=lambda p: (p.priority, p.name))

    def filter_by_categories(self, categories: set[str] | None) -> list[BasePlugin]:
        """Return plugins matching the given category names (case-insensitive)."""
        if not categories:
            return self.all()
        wanted = {c.strip().lower() for c in categories if c.strip()}
        return [p for p in self.all() if p.category.lower() in wanted]

    def load_builtin_plugins(self) -> None:
        """Import and register all built-in category plugins."""
        from ctf_tool.plugins.crypto import CryptoPlugin
        from ctf_tool.plugins.forensics import ForensicsPlugin
        from ctf_tool.plugins.misc import MiscPlugin
        from ctf_tool.plugins.osint import OsintPlugin
        from ctf_tool.plugins.pwn import PwnPlugin
        from ctf_tool.plugins.rev import RevPlugin
        from ctf_tool.plugins.web import WebPlugin

        for cls in (CryptoPlugin, OsintPlugin, ForensicsPlugin, WebPlugin, RevPlugin, PwnPlugin, MiscPlugin):
            self.register(cls())

    def load_external_dir(self, plugin_dir: Path) -> list[str]:
        """Dynamically load BasePlugin subclasses from `.py` files in a directory."""
        loaded: list[str] = []
        if not plugin_dir.is_dir():
            return loaded
        for py_file in sorted(plugin_dir.glob("*.py")):
            if py_file.name.startswith("_"):
                continue
            spec = importlib.util.spec_from_file_location(
                f"ctf_tool_ext_{py_file.stem}", py_file
            )
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            for _, obj in inspect.getmembers(module, inspect.isclass):
                if issubclass(obj, BasePlugin) and obj is not BasePlugin:
                    instance = obj()
                    self.register(instance)
                    loaded.append(instance.name)
        return loaded
