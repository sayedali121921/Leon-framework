"""Model backend interface and the local Ollama implementation."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
import json
from typing import Any
from urllib.error import URLError
from urllib.request import Request, urlopen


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


class LlamaServerBackend(ModelBackend):
    """Client for a local llama.cpp server with schema-generated GBNF constraints."""

    supports_grammar = True

    def __init__(self, base_url: str, model_name: str, grammar_dir: str = "data/grammars", timeout: float = 120.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.grammar_dir = grammar_dir
        self.timeout = timeout

    @staticmethod
    def server_args(executable: str, model_path: str, grammar_file: str | None = None) -> list[str]:
        args = [executable, "--model", model_path]
        if grammar_file:
            args.extend(["--grammar-file", grammar_file])
        return args

    def generate(self, prompt: str, system: str = "", tools: list[dict[str, Any]] | None = None,
                 keep_alive: str | int = "5m") -> dict[str, Any]:
        if tools:
            raise ModelBackendError("llama-server completion backend does not support chat tool definitions")
        return self._complete(prompt, system)

    def generate_structured(self, prompt: str, system: str, schema: dict[str, Any],
                            keep_alive: str | int = "5m", options: dict[str, Any] | None = None,
                            grammar_name: str | None = None, grammar_file: str | None = None) -> dict[str, Any]:
        from framework.orchestrator.grammar import schema_to_gbnf, write_schema_grammar

        output_path = write_schema_grammar(schema, self.grammar_dir, grammar_name or self.model_name, grammar_file)
        return self._complete(prompt, system, grammar=schema_to_gbnf(schema), grammar_file=str(output_path), options=options)

    def _complete(self, prompt: str, system: str, grammar: str | None = None,
                  grammar_file: str | None = None, options: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "prompt": f"{system}\n\n{prompt}" if system else prompt,
            "temperature": 0,
            **(options or {}),
        }
        if grammar is not None:
            # llama.cpp's completion API accepts the exact contents of --grammar-file as `grammar`.
            payload["grammar"] = grammar
        request = Request(
            self.base_url + "/completion", data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        try:
            with urlopen(request, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (OSError, URLError, ValueError) as exc:
            raise ModelBackendError(f"llama-server request failed: {exc}") from exc
        if not isinstance(result, dict) or not isinstance(result.get("content"), str):
            raise ModelBackendError("llama-server returned no completion content")
        return {"content": result["content"], "grammar_file": grammar_file}
