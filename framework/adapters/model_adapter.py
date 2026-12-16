"""Model backend interface and local llama.cpp chat client."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
import json
import hashlib
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from framework.token_estimation import count_rag_tokens


class ModelBackendError(RuntimeError):
    """An unavailable or malformed model backend response."""


class ModelBackend(ABC):
    """Stable interface used by agents and the router."""

    @abstractmethod
    def generate(self, prompt: str, system: str = "", tools: list[dict[str, Any]] | None = None,
                 keep_alive: str | int = "5m") -> dict[str, Any]:
        """Return a normalized assistant message."""

    def get_loaded_models(self) -> list[dict[str, Any]]:
        return []

    def generate_structured(self, prompt: str, system: str, schema: dict[str, Any],
                            keep_alive: str | int = "5m", options: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.generate(prompt, system=system, keep_alive=keep_alive)


class LlamaServerBackend(ModelBackend):
    """Client for llama-server's OpenAI-compatible chat completions API."""

    supports_grammar = True
    DEFAULT_MAX_OUTPUT_TOKENS = 1024
    MAX_OUTPUT_TOKENS = 4096
    MAX_RECOVERY_ATTEMPTS = 2
    CONTEXT_OUTPUT_RESERVE = 512

    def __init__(self, base_url: str, model_name: str, grammar_dir: str = "data/grammars",
                 timeout: float = 120.0, num_ctx: int = 8192,
                 model_path: str | Path | None = None, model_sha256: str | None = None) -> None:
        if num_ctx < 2048:
            raise ValueError("num_ctx must be at least 2048")
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.grammar_dir = grammar_dir
        self.timeout = timeout
        self.num_ctx = num_ctx
        self.model_path = Path(model_path) if model_path is not None else None
        self.model_sha256 = model_sha256.casefold() if model_sha256 else None
        self._pin_checked = False

    @staticmethod
    def server_args(executable: str, model_path: str, grammar_file: str | None = None,
                    context: int = 8192, gpu_layers: int = 99, port: str = "${PORT}") -> list[str]:
        args = [executable, "--model", model_path, "-c", str(context), "-ngl", str(gpu_layers), "--port", port]
        if grammar_file:
            args.extend(["--grammar-file", grammar_file])
        return args

    def generate(self, prompt: str, system: str = "", tools: list[dict[str, Any]] | None = None,
                 keep_alive: str | int = "5m") -> dict[str, Any]:
        return self._request(prompt, system, tools=tools)

    def get_loaded_models(self) -> list[dict[str, Any]]:
        request = Request(self.base_url + "/running", headers={"Accept": "application/json"}, method="GET")
        try:
            with urlopen(request, timeout=min(self.timeout, 10)) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (OSError, URLError, HTTPError, ValueError) as exc:
            raise ModelBackendError(f"unable to query llama-swap model state: {exc}") from exc
        if isinstance(result, list):
            return [dict(item) if isinstance(item, Mapping) else {"name": str(item)} for item in result]
        if isinstance(result, dict):
            models = result.get("models", result.get("running", []))
            if isinstance(models, list):
                return [dict(item) if isinstance(item, Mapping) else {"name": str(item)} for item in models]
        raise ModelBackendError("llama-swap returned an unexpected running-model response")

    def generate_structured(self, prompt: str, system: str, schema: dict[str, Any],
                            keep_alive: str | int = "5m", options: dict[str, Any] | None = None,
                            grammar_name: str | None = None, grammar_file: str | None = None) -> dict[str, Any]:
        from framework.orchestrator.grammar import write_schema_grammar

        output_path = write_schema_grammar(schema, self.grammar_dir, grammar_name or self.model_name, grammar_file)
        response = self._request(prompt, system, schema=schema, options=options)
        response["grammar_file"] = str(output_path)
        return response

    def _request(self, prompt: str, system: str, tools: list[dict[str, Any]] | None = None,
                 schema: dict[str, Any] | None = None, options: dict[str, Any] | None = None,
                 _recovery_attempt: int = 0) -> dict[str, Any]:
        self._verify_model_pin()
        generation = options or {}
        prompt_tokens = count_rag_tokens(prompt) + count_rag_tokens(system)
        context_output_budget = self.num_ctx - prompt_tokens - self.CONTEXT_OUTPUT_RESERVE
        if context_output_budget < 128:
            raise ModelBackendError(
                "model prompt leaves no safe output budget within the configured context window"
            )
        max_output_tokens = min(
            self.MAX_OUTPUT_TOKENS,
            max(self.DEFAULT_MAX_OUTPUT_TOKENS, self.num_ctx // 2),
            context_output_budget,
        )
        requested_output_tokens = int(generation.get("num_predict", self.DEFAULT_MAX_OUTPUT_TOKENS))
        payload: dict[str, Any] = {
            "model": self.model_name,
            "messages": ([{"role": "system", "content": system}] if system else []) + [{"role": "user", "content": prompt}],
            "temperature": generation.get("temperature", 0),
            "max_tokens": min(requested_output_tokens, max_output_tokens),
        }
        if tools:
            payload["tools"] = tools
        if schema is not None:
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {"name": "agent_response", "strict": True, "schema": schema},
            }
        request = Request(self.base_url + "/v1/chat/completions", data=json.dumps(payload).encode("utf-8"),
                          headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            # Preserve the server's bounded error message for diagnosis while
            # never echoing request messages, headers, or the raw response.
            try:
                body = json.loads(exc.read(4096).decode("utf-8"))
            except (OSError, UnicodeDecodeError, ValueError):
                body = None
            server_error = body.get("error") if isinstance(body, Mapping) else None
            server_message = server_error.get("message") if isinstance(server_error, Mapping) else None
            detail = f"HTTP {exc.code}: {exc.reason}"
            if isinstance(server_message, str) and server_message.strip():
                detail += f"; server: {server_message.strip()[:400]}"
            raise ModelBackendError(f"llama-server request failed for {self.model_name}: {detail}") from exc
        except (OSError, URLError, ValueError) as exc:
            raise ModelBackendError(f"llama-server request failed for {self.model_name}: {exc}") from exc
        choices = result.get("choices") if isinstance(result, dict) else None
        message = choices[0].get("message") if isinstance(choices, list) and choices else None
        if not isinstance(message, Mapping) or not isinstance(message.get("content"), str):
            raise ModelBackendError("llama-server returned no chat message content")
        finish_reason = choices[0].get("finish_reason")
        content = message["content"]
        max_tokens = payload["max_tokens"]
        needs_recovery = not content.strip() or finish_reason == "length"
        if needs_recovery and _recovery_attempt < self.MAX_RECOVERY_ATTEMPTS and max_tokens < max_output_tokens:
            # A reasoning model can consume its whole generation allowance
            # before completing the structured answer. Retry with a bounded,
            # context-aware increase; unresolved truncation remains an error.
            retry_options = dict(generation)
            retry_options["num_predict"] = min(max_tokens * 2, max_output_tokens)
            retried = self._request(
                prompt, system, tools=tools, schema=schema, options=retry_options,
                _recovery_attempt=_recovery_attempt + 1,
            )
            retried["recovery_attempts"] = _recovery_attempt + 1
            return retried
        if not content.strip():
            # Reasoning models can spend a small generation budget entirely in
            # a hidden reasoning channel. Never return that as a successful,
            # empty assistant answer or expose the private channel as fallback.
            raise ModelBackendError("llama-server returned an empty visible assistant message")
        if finish_reason == "length":
            raise ModelBackendError("llama-server response remained truncated after bounded output-budget retries")
        normalized = dict(message)
        normalized["finish_reason"] = finish_reason
        normalized["recovery_attempts"] = _recovery_attempt
        for metrics_key in ("usage", "timings"):
            metrics = result.get(metrics_key)
            if isinstance(metrics, Mapping):
                normalized[metrics_key] = {
                    str(key): value for key, value in metrics.items()
                    if isinstance(value, (int, float)) and not isinstance(value, bool)
                }
        return normalized

    def _verify_model_pin(self) -> None:
        if self._pin_checked:
            return
        if self.model_path is None or self.model_sha256 is None:
            raise ModelBackendError(f"Model {self.model_name} has no pinned GGUF path and SHA256 in local.yaml.")
        if not self.model_path.is_file():
            raise ModelBackendError(f"Model file for {self.model_name} is missing: {self.model_path}")
        digest = hashlib.sha256()
        with self.model_path.open("rb") as model_file:
            for block in iter(lambda: model_file.read(1024 * 1024), b""):
                digest.update(block)
        actual = digest.hexdigest()
        if actual.casefold() != self.model_sha256:
            raise ModelBackendError(f"Model integrity check failed for {self.model_name}: expected SHA256 {self.model_sha256}, got {actual}.")
        self._pin_checked = True


class StaticBackend(ModelBackend):
    """Deterministic backend for local development and regression tests."""

    def __init__(self, response: str | dict[str, Any]) -> None:
        self.response = response
        self.calls: list[dict[str, Any]] = []

    def generate(self, prompt: str, system: str = "", tools: list[dict[str, Any]] | None = None,
                 keep_alive: str | int = "5m") -> dict[str, Any]:
        self.calls.append({"prompt": prompt, "system": system, "tools": tools or [], "keep_alive": keep_alive})
        return {"content": self.response} if isinstance(self.response, str) else dict(self.response)
