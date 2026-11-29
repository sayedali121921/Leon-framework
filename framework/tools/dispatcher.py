"""Capability enforcement for model-requested parser operations."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from framework.adapters.sandbox_adapter import ToolSandbox
from framework.config.loader import DEFAULT_TOOL_TIMEOUTS


class ToolAccessDenied(PermissionError):
    """An agent asked for a capability it does not own."""


class ToolDispatcher:
    """Runs a fixed parser catalog inside the one sandbox execution boundary."""

    KNOWN_TOOLS = frozenset({"parse_nmap", "parse_log", "parse_pcap"})
    MAX_AUTOMATIC_RETRIES = 0
    MAX_FILE_BYTES = 128 * 1024 * 1024

    def __init__(
        self,
        sandbox: ToolSandbox,
        input_root: str | Path = Path("data/inputs"),
        timeouts: Mapping[str, int] | None = None,
    ) -> None:
        self.sandbox = sandbox
        self.input_root = Path(input_root).resolve()
        self.timeouts = {**DEFAULT_TOOL_TIMEOUTS, **dict(timeouts or {})}
        if set(self.timeouts) - self.KNOWN_TOOLS:
            raise ValueError("timeout configuration contains an unknown tool")
        if any(not isinstance(seconds, int) or not 1 <= seconds <= 300 for seconds in self.timeouts.values()):
            raise ValueError("tool timeouts must be between 1 and 300 seconds")

    def invoke(
        self,
        tool_name: str,
        payload: dict[str, Any],
        allowed_tools: Iterable[str],
        timeout: int | None = None,
        max_mem_mb: int = 256,
    ) -> dict[str, Any]:
        if tool_name not in self.KNOWN_TOOLS:
            raise ToolAccessDenied(f"unknown tool: {tool_name}")
        if tool_name not in set(allowed_tools):
            raise ToolAccessDenied(f"tool {tool_name} is not an allowed capability")
        timeout = self.timeouts[tool_name] if timeout is None else timeout
        if not 1 <= timeout <= 300:
            raise ValueError("tool timeout must be between 1 and 300 seconds")
        if tool_name in {"parse_log", "parse_pcap"}:
            self._validate_input_path(payload)
        encoded = json.dumps(payload, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 64 * 1024:
            raise ValueError("tool payload must be under 64 KiB; pass a local file path for large inputs")
        output = self.sandbox.execute(
            [
                sys.executable,
                "-m",
                "framework.tools.worker",
                "--tool",
                tool_name,
                "--timeout",
                str(timeout),
                "--max-mem-mb",
                str(max_mem_mb),
                "--input-root",
                str(self.input_root),
            ],
            timeout=timeout,
            max_mem_mb=max_mem_mb,
            input_data=encoded,
        )
        parsed = json.loads(output)
        if not isinstance(parsed, dict):
            raise ValueError("tool worker returned an invalid result")
        self._verify_result(tool_name, parsed)
        return parsed

    @staticmethod
    def _verify_result(tool_name: str, result: dict[str, Any]) -> None:
        """Validate parser output shape and scalar types before returning it to a model."""
        def is_count(value: Any) -> bool:
            return isinstance(value, int) and not isinstance(value, bool) and value >= 0

        if tool_name == "parse_nmap":
            if not is_count(result.get("host_count")) or not isinstance(result.get("hosts"), list):
                raise ValueError("parse_nmap returned an invalid result shape")
            if any(not isinstance(host, dict) or not isinstance(host.get("ports"), list) for host in result["hosts"]):
                raise ValueError("parse_nmap returned an invalid host record")
        elif tool_name == "parse_log":
            if not is_count(result.get("line_count")) or not isinstance(result.get("levels"), dict):
                raise ValueError("parse_log returned an invalid result shape")
        elif tool_name == "parse_pcap":
            if not is_count(result.get("packet_count")) or not is_count(result.get("captured_bytes")):
                raise ValueError("parse_pcap returned an invalid result shape")

    def _validate_input_path(self, payload: dict[str, Any]) -> Path:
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
