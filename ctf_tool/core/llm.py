"""Optional provider-agnostic LLM integration interface (disabled by default)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from typing import Any


class LLMProvider(ABC):
    """Provider-agnostic interface for optional hypothesis suggestion & trace explanation."""

    name: str = "disabled"

    @abstractmethod
    def is_enabled(self) -> bool:
        """Return True if this provider makes remote/local LLM calls."""

    @abstractmethod
    def suggest_hypotheses(self, challenge_summary: dict[str, Any]) -> list[str]:
        """Return ordered advisory strategy hints given safe non-flag triage metadata."""

    @abstractmethod
    def explain_trace(self, report_summary: dict[str, Any]) -> str:
        """Return a natural-language summary of verified solver evidence."""


class DisabledLLMProvider(LLMProvider):
    """Default deterministic offline no-op LLM provider."""

    name = "disabled"

    def is_enabled(self) -> bool:
        return False

    def suggest_hypotheses(self, challenge_summary: dict[str, Any]) -> list[str]:
        return []

    def explain_trace(self, report_summary: dict[str, Any]) -> str:
        return ""


class OpenAICompatibleLLMProvider(LLMProvider):
    """Stdlib OpenAI-compatible HTTP chat provider (requires explicit --allow-network & API key)."""

    name = "openai-compatible"

    def __init__(
        self,
        base_url: str = "https://api.openai.com/v1/chat/completions",
        model: str = "gpt-4o-mini",
        api_key: str = "",
        allow_network: bool = False,
        timeout_s: float = 15.0,
    ) -> None:
        self.base_url = base_url
        self.model = model
        self.api_key = api_key
        self.allow_network = allow_network
        self.timeout_s = timeout_s

    def is_enabled(self) -> bool:
        return bool(self.allow_network and self.api_key and self.base_url)

    def _chat(self, prompt: str) -> str:
        if not self.is_enabled():
            return ""
        body = json.dumps(
            {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": "You assist defensive CTF triage concisely without inventing outputs."},
                    {"role": "user", "content": prompt},
                ],
                "temperature": 0.1,
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            self.base_url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:  # noqa: S310
                data = json.loads(resp.read().decode("utf-8"))
                choices = data.get("choices") or []
                if choices:
                    return str(choices[0].get("message", {}).get("content", "")).strip()
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return ""
        return ""

    def suggest_hypotheses(self, challenge_summary: dict[str, Any]) -> list[str]:
        reply = self._chat(
            "Suggest 3 short CTF diagnostic hypotheses as lines for: "
            + json.dumps(challenge_summary)[:2000]
        )
        return [ln.lstrip("-*0123456789. ").strip() for ln in reply.splitlines() if ln.strip()][:5]

    def explain_trace(self, report_summary: dict[str, Any]) -> str:
        return self._chat("Summarize verified findings in 2 sentences: " + json.dumps(report_summary)[:2500])


def build_llm_provider(
    provider: str = "none",
    model: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    allow_network: bool = False,
) -> LLMProvider:
    """Factory returning DisabledLLMProvider unless explicitly configured and network-authorized."""
    if provider.lower() in ("none", "disabled", "") or not allow_network or not api_key:
        return DisabledLLMProvider()
    return OpenAICompatibleLLMProvider(
        base_url=base_url or "https://api.openai.com/v1/chat/completions",
        model=model or "gpt-4o-mini",
        api_key=api_key,
        allow_network=allow_network,
    )
