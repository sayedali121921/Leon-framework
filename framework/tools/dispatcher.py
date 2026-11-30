"""Capability enforcement for model-requested parser operations."""

from __future__ import annotations

import json
import sys
import hashlib
import threading
from collections import OrderedDict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from framework.adapters.sandbox_adapter import ToolSandbox
from framework.config.loader import DEFAULT_COMMAND_ALLOWLIST, DEFAULT_TOOL_TIMEOUTS, DEFAULT_PARSER_WORKER_ARGUMENT_TEMPLATE


class ToolAccessDenied(PermissionError):
    """An agent asked for a capability it does not own."""


class ToolDispatcher:
    """Runs a fixed parser catalog inside the one sandbox execution boundary."""

    KNOWN_TOOLS = frozenset({"parse_nmap", "parse_log", "parse_pcap"})
    MAX_AUTOMATIC_RETRIES = 0
    MAX_FILE_BYTES = 128 * 1024 * 1024
    MAX_CACHE_ENTRIES = 256

    def __init__(
        self,
        sandbox: ToolSandbox,
        input_root: str | Path = Path("data/inputs"),
        timeouts: Mapping[str, int] | None = None,
        command_allowlist: Mapping[str, Iterable[str]] | None = None,
    ) -> None:
        self.sandbox = sandbox
        self.input_root = Path(input_root).resolve()
        self.timeouts = {**DEFAULT_TOOL_TIMEOUTS, **dict(timeouts or {})}
        raw_allowlist = DEFAULT_COMMAND_ALLOWLIST if command_allowlist is None else command_allowlist
        self.command_allowlist: dict[str, dict[str, Any]] = {}
        for name, policy in raw_allowlist.items():
            if isinstance(policy, Mapping):
                self.command_allowlist[name] = {
                    "binary": policy.get("binary"),
                    "argv_template": list(policy.get("argv_template", [])),
                    "payload_fields": frozenset(policy.get("payload_fields", [])),
                }
            else:  # Compatibility for callers using the original field-only policy shape.
                self.command_allowlist[name] = {
                    "binary": "python", "argv_template": list(DEFAULT_PARSER_WORKER_ARGUMENT_TEMPLATE),
                    "payload_fields": frozenset(policy),
                }
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._cache_lock = threading.Lock()
        if set(self.timeouts) - self.KNOWN_TOOLS:
            raise ValueError("timeout configuration contains an unknown tool")
        if set(self.command_allowlist) - self.KNOWN_TOOLS:
            raise ValueError("command allowlist contains an unknown tool")
        if any(
            not policy["payload_fields"] or set(policy["payload_fields"]) - {"xml", "path"}
            or policy["binary"] != "python" or not policy["argv_template"]
            for policy in self.command_allowlist.values()
        ):
            raise ValueError("command allowlist contains an invalid worker policy")
        if any(not isinstance(seconds, int) or not 1 <= seconds <= 300 for seconds in self.timeouts.values()):
            raise ValueError("tool timeouts must be between 1 and 300 seconds")

    def invoke(
        self,
        tool_name: str,
        payload: dict[str, Any],
        allowed_tools: Iterable[str],
        timeout: int | None = None,
        max_mem_mb: int = 256,
        *,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        if tool_name not in self.KNOWN_TOOLS:
            raise ToolAccessDenied(f"unknown tool: {tool_name}")
        if tool_name not in self.command_allowlist:
            raise ToolAccessDenied(f"tool {tool_name} is not in the command allowlist")
        if tool_name not in set(allowed_tools):
            raise ToolAccessDenied(f"tool {tool_name} is not an allowed capability")
        if set(payload) - self.command_allowlist[tool_name]["payload_fields"]:
            raise ToolAccessDenied(f"payload fields for {tool_name} are outside the command allowlist")
        timeout = self.timeouts[tool_name] if timeout is None else timeout
        if not 1 <= timeout <= 300:
            raise ValueError("tool timeout must be between 1 and 300 seconds")
        resolved_path = self._validate_and_resolve_tool_input_path(payload) if tool_name in {"parse_log", "parse_pcap"} else None
        cache_key = self._build_tool_result_cache_key(tool_name, payload, resolved_path)
        with self._cache_lock:
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._cache.move_to_end(cache_key)
                return json.loads(json.dumps(cached))
        encoded = json.dumps(payload, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 64 * 1024:
            raise ValueError("tool payload must be under 64 KiB; pass a local file path for large inputs")
        arguments = [
            "-m", "framework.tools.parser_worker", "--tool", tool_name,
            "--timeout", str(timeout), "--max-mem-mb", str(max_mem_mb),
            "--input-root", str(self.input_root),
        ]
        self._verify_worker_command(tool_name, arguments, timeout, max_mem_mb)
        output = self.sandbox.execute(
            [sys.executable, *arguments],
            timeout=timeout,
            max_mem_mb=max_mem_mb,
            input_data=encoded,
        )
        parsed = json.loads(output)
        if not isinstance(parsed, dict):
            raise ValueError("tool worker returned an invalid result")
        self._verify_parser_result(tool_name, parsed)
        with self._cache_lock:
            self._cache[cache_key] = json.loads(json.dumps(parsed))
            self._cache.move_to_end(cache_key)
            while len(self._cache) > self.MAX_CACHE_ENTRIES:
                self._cache.popitem(last=False)
        return parsed

    def _verify_worker_command(self, tool_name: str, arguments: list[str], timeout: int, max_mem_mb: int) -> None:
        policy = self.command_allowlist[tool_name]
        values = {
            "tool": tool_name, "timeout": str(timeout), "memory": str(max_mem_mb),
            "input_root": str(self.input_root),
        }
        try:
            expected = [str(part).format_map(values) for part in policy["argv_template"]]
        except (KeyError, ValueError) as exc:
            raise ToolAccessDenied("worker command template is invalid") from exc
        if Path(sys.executable).name.casefold().startswith(policy["binary"].casefold()) is False or arguments != expected:
            raise ToolAccessDenied("worker binary or flags are outside the command allowlist")

    @staticmethod
    def _build_tool_result_cache_key(tool_name: str, payload: dict[str, Any], resolved_path: Path | None) -> str:
        cache_input: dict[str, Any] = {"tool": tool_name}
        if resolved_path is not None:
            stat = resolved_path.stat()
            cache_input["file"] = {
                "path": str(resolved_path), "size": stat.st_size, "mtime_ns": stat.st_mtime_ns,
            }
        else:
            cache_input["payload"] = payload
        canonical = json.dumps(cache_input, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _verify_parser_result(tool_name: str, result: dict[str, Any]) -> None:
        """Validate parser output shape and scalar types before returning it to a model."""
        def is_nonnegative_integer(value: Any) -> bool:
            return isinstance(value, int) and not isinstance(value, bool) and value >= 0

        if tool_name == "parse_nmap":
            if not is_nonnegative_integer(result.get("host_count")) or not isinstance(result.get("hosts"), list):
                raise ValueError("parse_nmap returned an invalid result shape")
            if any(not isinstance(host, dict) or not isinstance(host.get("ports"), list) for host in result["hosts"]):
                raise ValueError("parse_nmap returned an invalid host record")
        elif tool_name == "parse_log":
            if not is_nonnegative_integer(result.get("line_count")) or not isinstance(result.get("levels"), dict):
                raise ValueError("parse_log returned an invalid result shape")
        elif tool_name == "parse_pcap":
            if not is_nonnegative_integer(result.get("packet_count")) or not is_nonnegative_integer(result.get("captured_bytes")):
                raise ValueError("parse_pcap returned an invalid result shape")

    def _validate_and_resolve_tool_input_path(self, payload: dict[str, Any]) -> Path:
        raw_path = payload.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("file parser requires a non-empty relative path")
        candidate = Path(raw_path)
        if candidate.is_absolute() or candidate.drive:
            raise ValueError("file parser paths must be relative to data/inputs")
        try:
            resolved = (self.input_root / candidate).resolve(strict=True)
        except OSError as exc:
            raise ValueError("input file is unavailable") from exc
        if not resolved.is_relative_to(self.input_root) or not resolved.is_file():
            raise ValueError("file parser path must resolve to a file under data/inputs")
        if resolved.stat().st_size > self.MAX_FILE_BYTES:
            raise ValueError("file parser input exceeds the 128 MiB limit")
        return resolved
