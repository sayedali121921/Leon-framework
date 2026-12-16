"""Shared execution boundary for platform-specific sandbox runners."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from typing import Protocol


class SandboxRunner(Protocol):
    """Run one validated tool invocation inside an OS-enforced sandbox."""

    def run_tool(
        self,
        *,
        task_id: str,
        tool_name: str,
        arguments: Sequence[str],
        timeout_seconds: int,
        allowed_cidrs: Sequence[str],
        binary_path: str,
        distro: str | None = None,
    ) -> subprocess.CompletedProcess[str]: ...
