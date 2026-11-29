"""Model backend interface and the local Ollama implementation."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any


class ModelBackendError(RuntimeError):
    """An unavailable or malformed model backend response."""


class ModelBackend(ABC):
    """Stable interface used by agents and the router, never Ollama directly."""

    @abstractmethod
    def generate(
        self,
        prompt: str,
        system: str = "",
        tools: list[dict[str, Any]] | None = None,
        keep_alive: str | int = "5m",
    ) -> dict[str, Any]:
        """Return a normalized message dictionary with at least `content`."""

    def loaded_models(self) -> list[dict[str, Any]]:
        """Return backend model state when available; safe default for mocks."""
        return []

    def generate_structured(
        self,
        prompt: str,
        system: str,
        schema: dict[str, Any],
        keep_alive: str | int = "5m",
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Request schema-constrained output where a backend supports it."""
        return self.generate(prompt, system=system, keep_alive=keep_alive)


class OllamaBackend(ModelBackend):
    """Ollama chat adapter. Import is lazy so non-Ollama tests stay lightweight."""

    def __init__(self, model_name: str, host: str | None = None, num_ctx: int = 8192) -> None:
        if num_ctx < 2048:
            raise ValueError("num_ctx must be at least 2048")
        self.model_name = model_name
        self.host = host
        self.num_ctx = num_ctx

    def _client(self) -> Any:
        try:
            import ollama
        except ImportError as exc:
            raise ModelBackendError("Ollama support requires `pip install .[ollama]`") from exc
        return ollama.Client(host=self.host) if self.host else ollama

    def generate(
        self,
        prompt: str,
        system: str = "",
        tools: list[dict[str, Any]] | None = None,
        keep_alive: str | int = "5m",
    ) -> dict[str, Any]:
        return self._generate(prompt, system, tools, keep_alive)

    def generate_structured(
        self,
        prompt: str,
        system: str,
        schema: dict[str, Any],
        keep_alive: str | int = "5m",
        options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._generate(prompt, system, None, keep_alive, response_format=schema, extra_options=options)

    def _generate(
        self,
        prompt: str,
        system: str,
        tools: list[dict[str, Any]] | None,
        keep_alive: str | int,
        response_format: dict[str, Any] | None = None,
        extra_options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            user_prompt = prompt
            if response_format is not None and "qwen3" in self.model_name.casefold():
                user_prompt += "\n/no_think"
            parameters: dict[str, Any] = {
                "model": self.model_name,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user_prompt},
                ],
                "tools": tools or [],
                "keep_alive": keep_alive,
                "options": {"num_ctx": self.num_ctx, **(extra_options or {})},
            }
            if response_format is not None:
                parameters["format"] = response_format
            response = self._client().chat(**parameters)
        except Exception as exc:  # Backend-specific exceptions are normalized here.
            raise ModelBackendError(f"Ollama generation failed for {self.model_name}: {exc}") from exc
        message = response.get("message") if isinstance(response, Mapping) else getattr(response, "message", None)
        if not isinstance(message, Mapping) and callable(getattr(message, "model_dump", None)):
            message = message.model_dump()
        if not isinstance(message, Mapping) or "content" not in message:
            raise ModelBackendError("Ollama returned no message content")
        return dict(message)

    def loaded_models(self) -> list[dict[str, Any]]:
        try:
            response = self._client().ps()
        except Exception as exc:
            raise ModelBackendError(f"unable to query Ollama state: {exc}") from exc
        models = response.get("models", []) if isinstance(response, Mapping) else getattr(response, "models", [])
        return [
            dict(item) if isinstance(item, Mapping)
            else item.model_dump() if callable(getattr(item, "model_dump", None))
            else {"name": str(item)}
            for item in models
        ]


class StaticBackend(ModelBackend):
    """Deterministic backend for local development and regression tests."""

    def __init__(self, response: str | dict[str, Any]) -> None:
        self.response = response
        self.calls: list[dict[str, Any]] = []

    def generate(
        self,
        prompt: str,
        system: str = "",
        tools: list[dict[str, Any]] | None = None,
        keep_alive: str | int = "5m",
    ) -> dict[str, Any]:
        self.calls.append({"prompt": prompt, "system": system, "tools": tools or [], "keep_alive": keep_alive})
        return {"content": self.response} if isinstance(self.response, str) else dict(self.response)
