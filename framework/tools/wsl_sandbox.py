"""Windows-hosted runner for the OS-isolated Kali WSL tool environment."""

from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from typing import Any


WSL_SANDBOX_HELPER = "/usr/local/libexec/leon-framework-sandbox-runner"
GENERATED_SCRIPT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,59}\.py\Z")


class WSLSandboxError(OSError):
    """Raised when the configured WSL sandbox is missing or rejects a run."""


class WSLSandboxRunner:
    """Run a registered tool in the provisioned, CIDR-filtered Kali sandbox.

    The Windows process sends only a tool name, argv, task id, and the already
    validated target CIDRs. The root-owned WSL helper applies the nftables
    policy, drops to the dedicated tool account, and starts Bubblewrap.
    """

    def __init__(
        self,
        *,
        distro: str = "kali-linux",
        wsl_executable: str = "wsl.exe",
        helper_path: str = WSL_SANDBOX_HELPER,
        process_runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        if not distro or distro.startswith("-") or any(char.isspace() for char in distro):
            raise ValueError("WSL distro name must be a single non-option value")
        if not helper_path.startswith("/") or "\x00" in helper_path:
            raise ValueError("WSL sandbox helper path must be an absolute Linux path")
        self.distro = distro
        self.wsl_executable = wsl_executable
        self.helper_path = helper_path
        self.process_runner = process_runner

    def run_tool(
        self,
        *,
        task_id: str,
        tool_name: str,
        arguments: Sequence[str],
        timeout_seconds: int,
        allowed_cidrs: Sequence[str],
        binary_path: str | None = None,
        distro: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run a tool in WSL and return its captured process result."""
        payload: dict[str, Any] = {
            "task_id": task_id,
            "tool": tool_name,
            "arguments": list(arguments),
            "timeout_seconds": timeout_seconds,
            "allowed_cidrs": list(allowed_cidrs),
        }
        if binary_path is not None:
            payload["binary_path"] = binary_path
        return self._invoke(payload, timeout_seconds, [tool_name, *arguments], distro=distro)

    def run_generated_code(
        self,
        *,
        task_id: str,
        script_name: str,
        source: str,
        arguments: Sequence[str] = (),
        timeout_seconds: int,
        allowed_cidrs: Sequence[str],
    ) -> subprocess.CompletedProcess[str]:
        """Run generated Python source from the task workspace in the sandbox."""
        if not isinstance(script_name, str) or not GENERATED_SCRIPT_NAME.fullmatch(script_name):
            raise ValueError("generated script name must be a simple .py filename")
        if not isinstance(source, str) or "\x00" in source:
            raise ValueError("generated source must be text without NUL bytes")
        payload: dict[str, Any] = {
            "task_id": task_id,
            "tool": "python3",
            "arguments": list(arguments),
            "timeout_seconds": timeout_seconds,
            "allowed_cidrs": list(allowed_cidrs),
            "generated_code": {
                "script_name": script_name,
                "source_b64": base64.b64encode(source.encode("utf-8")).decode("ascii"),
            },
        }
        return self._invoke(payload, timeout_seconds, ["python3", script_name, *arguments])

    def _invoke(
        self,
        payload: dict[str, Any],
        timeout_seconds: int,
        result_args: Sequence[str],
        *,
        distro: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        if not shutil.which(self.wsl_executable):
            raise WSLSandboxError(f"WSL executable {self.wsl_executable!r} was not found")
        if not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 3600:
            raise ValueError("sandbox timeout must be between 1 and 3600 seconds")
        encoded_request = json.dumps(payload, separators=(",", ":"))
        if len(encoded_request) > 1_000_000:
            raise ValueError("sandbox request exceeds the 1 MiB limit")

        selected_distro = distro or self.distro
        if (
            not selected_distro
            or selected_distro.startswith("-")
            or any(char.isspace() for char in selected_distro)
            or "\x00" in selected_distro
        ):
            raise ValueError("WSL distro name must be a single non-option value")

        command = [
            self.wsl_executable,
            "-d", selected_distro,
            "-u", "root",
            "--", "/usr/bin/python3", "-I", self.helper_path,
        ]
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
            # The helper applies the shorter tool timeout and kills the entire
            # sandbox process group. This outer timeout is only a WSL watchdog.
            raise
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "sandbox helper failed").strip()
            raise WSLSandboxError(detail)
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
            raise WSLSandboxError("WSL sandbox helper returned an invalid result") from exc
        if timed_out:
            raise subprocess.TimeoutExpired(
                list(result_args), timeout_seconds, output=stdout, stderr=stderr
            )
        completed_result = subprocess.CompletedProcess(
            args=list(result_args),
            returncode=returncode,
            stdout=stdout,
            stderr=stderr,
        )
        completed_result.output_limited = output_limited
        return completed_result
