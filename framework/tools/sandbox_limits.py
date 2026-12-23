"""Resource ceilings applied to every registered tool process and descendant."""

from __future__ import annotations

from collections.abc import Sequence


MAX_TOOL_ADDRESS_SPACE_BYTES = 1_073_741_824
MAX_TOOL_PROCESS_COUNT = 32
MAX_TOOL_CPU_SECONDS = 600


def resource_limited_command(command: Sequence[str], *, cpu_seconds: int) -> list[str]:
    if not command or any(not isinstance(part, str) or not part or "\x00" in part for part in command):
        raise ValueError("tool command must contain non-empty arguments without NUL bytes")
    if not isinstance(cpu_seconds, int) or isinstance(cpu_seconds, bool) or not 1 <= cpu_seconds <= MAX_TOOL_CPU_SECONDS:
        raise ValueError(f"CPU limit must be between 1 and {MAX_TOOL_CPU_SECONDS} seconds")
    return [
        "/usr/bin/prlimit",
        f"--as={MAX_TOOL_ADDRESS_SPACE_BYTES}",
        f"--cpu={cpu_seconds}",
        f"--nproc={MAX_TOOL_PROCESS_COUNT}",
        "--",
        *command,
    ]
