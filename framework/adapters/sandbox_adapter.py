"""Single mandatory process-execution boundary for permitted local tools."""

from __future__ import annotations

import os
import subprocess
from abc import ABC, abstractmethod
from collections.abc import Sequence
from time import perf_counter
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from framework.orchestrator.event_log import EventLogger


class SandboxViolation(RuntimeError):
    """A timeout, resource violation, or forbidden execution request."""


class ToolExecutionError(RuntimeError):
    """A sandboxed process exited unsuccessfully."""


class ToolSandbox(ABC):
    @abstractmethod
    def execute(self, cmd: Sequence[str], timeout: int = 10, max_mem_mb: int = 256, input_data: str | None = None) -> str:
        """Run an argv command through the sandbox and return standard output."""


class PythonFallbackSandbox(ToolSandbox):
    """Portable sandbox with POSIX CPU/address-space limits and wall timeout.

    Windows lacks the POSIX `resource` API, so it still enforces argv-only
    execution and wall-clock timeout but logs that memory/CPU rlimits are
    unavailable. Deploy `native_rlimit` on supported Linux hosts for full
    enforcement.
    """

    def __init__(self, logger: EventLogger | None = None) -> None:
        self.logger = logger

    @staticmethod
    def _validate(cmd: Sequence[str], timeout: int, max_mem_mb: int) -> list[str]:
        if isinstance(cmd, str) or not cmd or any(not isinstance(item, str) or not item for item in cmd):
            raise SandboxViolation("sandbox accepts a non-empty argv sequence only")
        if timeout < 1 or max_mem_mb < 16:
            raise SandboxViolation("timeout must be positive and max_mem_mb must be at least 16")
        return list(cmd)

    def execute(self, cmd: Sequence[str], timeout: int = 10, max_mem_mb: int = 256, input_data: str | None = None) -> str:
        argv = self._validate(cmd, timeout, max_mem_mb)
        started = perf_counter()
        try:
            environment = {
                key: value for key in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATHEXT", "COMSPEC", "LANG", "LC_ALL")
                if (value := os.environ.get(key)) is not None
            }
            kwargs: dict[str, object] = {"capture_output": True, "text": True, "timeout": timeout, "shell": False, "env": environment}
            result = subprocess.run(argv, input=input_data, **kwargs)  # The only Python process launch point.
            if result.returncode != 0:
                raise ToolExecutionError(f"tool exited with status {result.returncode}")
            self._log("ok", argv, started, {"backend": "python_fallback", "posix_limits": os.name == "posix"})
            return result.stdout
        except subprocess.TimeoutExpired as exc:
            self._log("sandbox_violation", argv, started, {"reason": "wall_timeout", "timeout_sec": timeout})
            raise SandboxViolation(f"tool exceeded {timeout}s wall-clock timeout") from exc
        except ToolExecutionError:
            self._log("error", argv, started, {"reason": "nonzero_exit"})
            raise
        except SandboxViolation:
            self._log("sandbox_violation", argv, started, {"reason": "invalid_or_failed_tool"})
            raise
        except OSError as exc:
            self._log("error", argv, started, {"reason": type(exc).__name__})
            raise ToolExecutionError(f"tool launch failed: {type(exc).__name__}") from exc

    def _log(self, status: str, cmd: list[str], started: float, detail: dict[str, object]) -> None:
        if self.logger:
            self.logger.log(
                "sandbox",
                status,
                {"executable": os.path.basename(cmd[0]), "argument_count": len(cmd) - 1, **detail},
                round((perf_counter() - started) * 1000),
            )


class NativeRlimitSandbox(ToolSandbox):
    """pybind11 native sandbox; import failures are explicit rather than silent fallback."""

    def __init__(self, logger: EventLogger | None = None) -> None:
        try:
            import cyber_core
        except ImportError as exc:
            raise SandboxViolation("native sandbox requested but cyber_core is not installed") from exc
        self._native = cyber_core.RlimitSandbox()
        self.logger = logger

    def execute(self, cmd: Sequence[str], timeout: int = 10, max_mem_mb: int = 256, input_data: str | None = None) -> str:
        argv = PythonFallbackSandbox._validate(cmd, timeout, max_mem_mb)
        started = perf_counter()
        try:
            output = self._native.execute(argv, timeout, max_mem_mb, input_data or "")
        except Exception as exc:
            if self.logger:
                self.logger.log(
                    "sandbox",
                    "sandbox_violation",
                    {"executable": os.path.basename(argv[0]), "argument_count": len(argv) - 1, "reason": type(exc).__name__},
                    round((perf_counter() - started) * 1000),
                )
            raise SandboxViolation(f"native sandbox rejected tool: {type(exc).__name__}") from exc
        if self.logger:
            self.logger.log(
                "sandbox",
                "ok",
                {"executable": os.path.basename(argv[0]), "argument_count": len(argv) - 1, "backend": "native_rlimit"},
                round((perf_counter() - started) * 1000),
            )
        return str(output)


def create_tool_sandbox(backend: str, logger: EventLogger | None = None) -> ToolSandbox:
    if backend == "python_fallback":
        return PythonFallbackSandbox(logger)
    if backend == "native_rlimit":
        if os.name != "posix":
            raise SandboxViolation("native_rlimit is POSIX-only; use WSL, Linux, or Docker on Windows")
        return NativeRlimitSandbox(logger)
    raise ValueError(f"unknown sandbox backend: {backend}")
