"""Subprocess path for registered tools with an explicit sandbox boundary."""

from __future__ import annotations

import ipaddress
import re
import subprocess
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from framework.api.approval import ApprovalGate
    from framework.orchestrator.task_state import TaskStateStore

from .registry import RegisteredTool
from .sandbox_runner import SandboxRunner
from .scope import TargetScope, TargetScopeError, current_task_target_scope, load_target_scope


class ToolExecutionError(RuntimeError):
    """A registered tool could not be executed safely or returned a timeout."""


class RegisteredToolExecutor:
    """Execute a registered binary directly and record its result in task state.

    Registry membership is the tool-name allowlist, and each argument vector must
    match its registered template exactly, with validation for placeholder values.
    ``execution_enabled`` defaults to false as a safety latch. Enabling it is
    temporary: callers must use only loopback/test commands until approval and
    sandbox phases are complete.
    """

    def __init__(
        self,
        registry: Mapping[str, RegisteredTool],
        state_store: TaskStateStore,
        *,
        execution_enabled: bool = False,
        runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
        sandbox_runner: SandboxRunner | None = None,
        target_scope: TargetScope | None = None,
        approval_gate: ApprovalGate | None = None,
    ) -> None:
        self.registry = dict(registry)
        self.state_store = state_store
        self.execution_enabled = execution_enabled
        self.runner = runner
        self.sandbox_runner = sandbox_runner
        self.target_scope = target_scope or load_target_scope()
        self.approval_gate = approval_gate

    def execute(
        self,
        task_id: str,
        tool_name: str,
        arguments: list[str],
        *,
        cwd: str | Path | None = None,
    ) -> dict[str, Any]:
        target_scope = current_task_target_scope(self.target_scope)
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
        if self.runner is None and self.sandbox_runner is None:
            self._reject(task_id, tool_name, "sandbox_runner_unavailable")
            raise ToolExecutionError(
                "registered tool execution requires a configured sandbox runner"
            )
        if not isinstance(arguments, list) or any(not isinstance(arg, str) or "\x00" in arg for arg in arguments):
            self._reject(task_id, tool_name, "invalid_argument_vector")
            raise ToolExecutionError("tool arguments must be a list of strings without NUL bytes")
        try:
            self._validate_arguments(tool, arguments)
        except ValueError as exc:
            self._reject(task_id, tool_name, "argument_validation_failed")
            raise ToolExecutionError(f"arguments for registered tool {tool_name!r} were rejected: {exc}") from exc
        try:
            target_scope.validate_tool_arguments(tool, arguments)
        except TargetScopeError as exc:
            self._reject(task_id, tool_name, "target_out_of_scope")
            raise ToolExecutionError(f"target scope rejected tool {tool_name!r}: {exc}") from exc

        if tool.requires_approval:
            if self.approval_gate is None:
                self._reject(task_id, tool_name, "approval_gate_unavailable")
                raise ToolExecutionError(
                    f"tool {tool_name!r} requires human approval, but no ApprovalGate is configured"
                )
            target = _approval_target(tool, arguments)
            risk = "medium" if tool.risk_level == "recon" else "high"
            description = f"Execute {tool.name} against {target}; risk: {tool.risk_level}."
            self.state_store.append_task_state_event(task_id, "tool_approval_requested", {
                "tool": tool_name,
                "target": target,
                "risk_level": tool.risk_level,
                "idempotent": tool.idempotent,
            })
            try:
                self.approval_gate.checkpoint(task_id, description, risk, tool.idempotent)
            except Exception as exc:
                kind = "tool_approval_rejected" if type(exc).__name__ == "TaskRejected" else "tool_approval_failed"
                self.state_store.append_task_state_event(task_id, kind, {
                    "tool": tool_name,
                    "reason": type(exc).__name__,
                })
                raise
            self.state_store.append_task_state_event(task_id, "tool_approval_granted", {
                "tool": tool_name,
                "target": target,
            })

        argv = [tool.binary_path, *arguments]
        started = time.monotonic()
        try:
            if self.sandbox_runner is not None:
                completed = self.sandbox_runner.run_tool(
                    task_id=task_id,
                    tool_name=tool.name,
                    arguments=arguments,
                    timeout_seconds=tool.timeout_seconds,
                    allowed_cidrs=target_scope.allowed_cidrs,
                    binary_path=tool.binary_path,
                    **({"distro": tool.execution_distro} if tool.execution_backend == "wsl" else {}),
                )
            else:
                # An explicitly injected runner is retained for unit tests and
                # controlled local commands. Production callers must configure
                # the OS-enforced sandbox runner above.
                assert self.runner is not None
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
            "output_limited": bool(getattr(completed, "output_limited", False)),
        }
        self.state_store.append_task_state_event(task_id, "tool_execution", result)
        return result

    def _reject(self, task_id: str, tool_name: str, reason: str) -> None:
        self.state_store.append_task_state_event(task_id, "tool_execution_rejected", {
            "tool": tool_name,
            "reason": reason,
        })

    @classmethod
    def _validate_arguments(cls, tool: RegisteredTool, arguments: list[str]) -> None:
        template = tool.argument_template
        if len(arguments) != len(template):
            raise ValueError("argument count does not match the registered template")
        for expected, actual in zip(template, arguments, strict=True):
            if expected.startswith("{") and expected.endswith("}"):
                cls._validate_template_value(expected[1:-1], actual, tool_name=tool.name)
            elif actual != expected:
                raise ValueError("literal flags and values must exactly match the registered template")

    @staticmethod
    def _validate_template_value(placeholder: str, value: str, *, tool_name: str | None = None) -> None:
        if not value or value.startswith("-") or any(
            char in value for char in ";&|`$><\"'\r\n\t\x00"
        ):
            raise ValueError(f"{placeholder} contains an empty, option-like, or command-injection value")
        if placeholder in {"target", "url", "service"} and any(char.isspace() for char in value):
            raise ValueError(f"{placeholder} must be a single argument without whitespace")
        if placeholder == "target":
            if tool_name == "nikto" and _is_http_url_target(value):
                return
            if not _is_ip_or_hostname(value):
                raise ValueError("target must be an IP address, CIDR, or hostname")
        elif placeholder == "url":
            parsed = urlsplit(value)
            try:
                valid_port = parsed.port is None or 1 <= parsed.port <= 65535
            except ValueError:
                valid_port = False
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or not valid_port
                or parsed.username is not None
                or parsed.password is not None
            ):
                raise ValueError("url must be an HTTP(S) URL with a valid host and port")
            if not _is_ip_or_hostname(parsed.hostname):
                raise ValueError("url host must be an IP address or hostname")
        elif placeholder in {"wordlist", "userlist", "passlist"}:
            if any(ord(char) < 32 for char in value):
                raise ValueError(f"{placeholder} must be a path without control characters")
        elif placeholder == "service":
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", value):
                raise ValueError("service must be a simple protocol/service name")


def _is_ip_or_hostname(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        try:
            ipaddress.ip_network(value, strict=False)
            return "/" in value
        except ValueError:
            if value.casefold() == "localhost":
                return True
            if len(value) > 254:
                return False
            if value.endswith("."):
                value = value[:-1]
            if len(value) > 253:
                return False
            labels = value.split(".")
            return bool(labels) and all(
                1 <= len(label) <= 63
                and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
                for label in labels
            )


def _is_http_url_target(value: str) -> bool:
    parsed = urlsplit(value)
    try:
        valid_port = parsed.port is None or 1 <= parsed.port <= 65535
    except ValueError:
        valid_port = False
    return (
        parsed.scheme in {"http", "https"}
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
        and valid_port
        and _is_ip_or_hostname(parsed.hostname or "")
    )


def _approval_target(tool: RegisteredTool, arguments: list[str]) -> str:
    for template, value in zip(tool.argument_template, arguments, strict=True):
        if template == "{target}":
            return value
        if template == "{url}":
            return urlsplit(value).hostname or "configured URL host"
    return "configured target"


def _as_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value
