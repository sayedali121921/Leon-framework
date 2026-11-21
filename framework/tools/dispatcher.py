"""Capability enforcement for model-requested parser operations."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from framework.adapters.sandbox_adapter import ToolSandbox


class ToolAccessDenied(PermissionError):
    """An agent asked for a capability it does not own."""


class ToolDispatcher:
    """Runs a fixed parser catalog inside the one sandbox execution boundary."""

    KNOWN_TOOLS = frozenset({"parse_nmap", "parse_log", "parse_pcap"})

    def __init__(self, sandbox: ToolSandbox) -> None:
        self.sandbox = sandbox

    def invoke(
        self,
        tool_name: str,
        payload: dict[str, Any],
        allowed_tools: Iterable[str],
        timeout: int = 10,
        max_mem_mb: int = 256,
    ) -> dict[str, Any]:
        if tool_name not in self.KNOWN_TOOLS:
            raise ToolAccessDenied(f"unknown tool: {tool_name}")
        if tool_name not in set(allowed_tools):
            raise ToolAccessDenied(f"tool {tool_name} is not an allowed capability")
        encoded = json.dumps(payload, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 64 * 1024:
            raise ValueError("tool payload must be under 64 KiB; pass a local file path for large inputs")
        output = self.sandbox.execute(
            [sys.executable, "-m", "framework.tools.worker", "--tool", tool_name, "--payload", encoded],
            timeout=timeout,
            max_mem_mb=max_mem_mb,
        )
        parsed = json.loads(output)
        if not isinstance(parsed, dict):
            raise ValueError("tool worker returned an invalid result")
        return parsed

