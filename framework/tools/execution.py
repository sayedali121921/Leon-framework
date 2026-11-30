"""Temporary subprocess path for registered tools.

This runner is not sandboxed and does not enforce the live-tool allowlist,
target scope, or approval gate. Keep it disabled until those controls are wired.
"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from framework.orchestrator.task_state import TaskStateStore

from .registry import RegisteredTool


class ToolExecutionError(RuntimeError):
    """A registered tool could not be executed safely or returned a timeout."""


class RegisteredToolExecutor:
    """Execute a registered binary directly and record its result in task state.

    ``execution_enabled`` defaults to false as a safety latch. Enabling it is
    temporary: callers must use only loopback/test commands until the allowlist,
    scope, approval, and sandbox phases are complete.
    """

    def __init__(
        self,
        registry: Mapping[str, RegisteredTool],
        state_store: TaskStateStore,
        *,
        execution_enabled: bool = False,
        runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        self.registry = dict(registry)
        self.state_store = state_store
        self.execution_enabled = execution_enabled
        self.runner = runner

    def execute(
        self,
        task_id: str,
        tool_name: str,
        arguments: list[str],
        *,
        cwd: str | Path | None = None,
    ) -> dict[str, Any]:
        tool = self.registry.get(tool_name)
        if tool is None:
            self.state_store.append_task_state_event(task_id, "tool_execution_rejected", {
                "tool": tool_name, "reason": "tool_not_registered",
            })
            raise ToolExecutionError(f"tool {tool_name!r} is not registered")
        if not self.execution_enabled:
            self.state_store.append_task_state_event(task_id, "tool_execution_rejected", {
                "tool": tool_name, "reason": "execution_disabled",
            })
            raise ToolExecutionError(
                "registered tool execution is disabled until live-tool safety controls are wired"
            )
        if not isinstance(arguments, list) or any(not isinstance(arg, str) or "\x00" in arg for arg in arguments):
            self.state_store.append_task_state_event(task_id, "tool_execution_rejected", {
                "tool": tool_name, "reason": "invalid_argument_vector",
            })
            raise ToolExecutionError("tool arguments must be a list of strings without NUL bytes")

        argv = [tool.binary_path, *arguments]
        started = time.monotonic()
        try:
            completed = self.runner(
                argv,
                capture_output=True,
                text=True,
                timeout=tool.timeout_seconds,
                cwd=str(cwd) if cwd is not None else None,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed = time.monotonic() - started
            result = {
                "tool": tool_name,
                "argv": argv,
                "stdout": _as_text(exc.stdout),
                "stderr": _as_text(exc.stderr),
                "returncode": None,
                "elapsed_seconds": elapsed,
                "timed_out": True,
            }
            self.state_store.append_task_state_event(task_id, "tool_execution", result)
            return result
        except OSError as exc:
            self.state_store.append_task_state_event(task_id, "tool_execution_error", {
                "tool": tool_name,
                "argv": argv,
                "error": f"{type(exc).__name__}: {exc}",
                "elapsed_seconds": time.monotonic() - started,
            })
            raise ToolExecutionError(f"could not start registered tool {tool_name!r}: {exc}") from exc

        result = {
            "tool": tool_name,
            "argv": argv,
            "stdout": completed.stdout or "",
            "stderr": completed.stderr or "",
            "returncode": completed.returncode,
            "elapsed_seconds": time.monotonic() - started,
            "timed_out": False,
        }
        self.state_store.append_task_state_event(task_id, "tool_execution", result)
        return result


def _as_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value
