"""Native Linux adapter for the root-owned sandbox helper."""

from __future__ import annotations

import base64
import json
import shutil
import subprocess
from collections.abc import Callable, Sequence
from typing import Any


LINUX_SANDBOX_HELPER = "/usr/local/libexec/leon-framework-sandbox-runner"


class LinuxSandboxError(OSError):
    """Raised when the native Linux sandbox helper is unavailable or rejects a run."""


class LinuxSandboxRunner:
    """Invoke the provisioned Linux sandbox without a shell or interactive sudo."""

    def __init__(
        self,
        *,
        helper_path: str = LINUX_SANDBOX_HELPER,
        sudo_executable: str = "sudo",
        process_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        if not helper_path.startswith("/") or "\x00" in helper_path:
            raise ValueError("Linux sandbox helper path must be an absolute path")
        if not sudo_executable or sudo_executable.startswith("-") or "\x00" in sudo_executable:
            raise ValueError("sudo executable must be a non-option command name")
        self.helper_path = helper_path
        self.sudo_executable = sudo_executable
        self.process_runner = process_runner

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
    ) -> subprocess.CompletedProcess[str]:
        if distro is not None:
            raise ValueError("a WSL distro cannot be selected for the native Linux sandbox")
        payload: dict[str, Any] = {
            "task_id": task_id,
            "tool": tool_name,
            "arguments": list(arguments),
            "timeout_seconds": timeout_seconds,
            "allowed_cidrs": list(allowed_cidrs),
            "binary_path": binary_path,
        }
        return self._invoke(payload, timeout_seconds, [tool_name, *arguments])

    def _invoke(
        self,
        payload: dict[str, Any],
        timeout_seconds: int,
        result_args: Sequence[str],
    ) -> subprocess.CompletedProcess[str]:
        if not shutil.which(self.sudo_executable):
            raise LinuxSandboxError(f"sudo executable {self.sudo_executable!r} was not found")
        if not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 3600:
            raise ValueError("sandbox timeout must be between 1 and 3600 seconds")
        encoded_request = json.dumps(payload, separators=(",", ":"))
        if len(encoded_request) > 1_000_000:
            raise ValueError("sandbox request exceeds the 1 MiB limit")

        command = [self.sudo_executable, "-n", "--", self.helper_path]
        try:
            completed = self.process_runner(
                command,
                input=encoded_request,
                capture_output=True,
                text=True,
                timeout=timeout_seconds + 45,
                check=False,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            raise
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "Linux sandbox helper failed").strip()
            if "a password is required" in detail.casefold() or "not allowed to execute" in detail.casefold():
                detail = "Linux sandbox privilege setup is missing; run the guided sandbox setup"
            raise LinuxSandboxError(detail)
        try:
            response = json.loads(completed.stdout)
            stdout = base64.b64decode(response["stdout_b64"], validate=True).decode(
                "utf-8", errors="replace"
            )
            stderr = base64.b64decode(response["stderr_b64"], validate=True).decode(
                "utf-8", errors="replace"
            )
            returncode = int(response["returncode"])
            timed_out = bool(response["timed_out"])
            output_limited = bool(response.get("output_limited", False))
        except (ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
            raise LinuxSandboxError("Linux sandbox helper returned an invalid result") from exc
        if timed_out:
            raise subprocess.TimeoutExpired(
                list(result_args), timeout_seconds, output=stdout, stderr=stderr
            )
        result = subprocess.CompletedProcess(
            args=list(result_args),
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
        )
        result.output_limited = output_limited
        return result
