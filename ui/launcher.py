"""Start the pywebview operator client and, for packaged builds, setup wizard."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import socket
import sys
import subprocess
import threading
import time
from typing import Any
from urllib.parse import urlparse
from urllib.request import urlopen, Request

from framework.interface.connection import APIConnection, load_connection
from framework.system_check import (
    SystemCheckResult,
    app_data_dir,
    app_log_dir,
    download_embedding_model,
    install_embedding_binding,
    install_llama_server,
    install_llama_swap,
    run_system_check,
)


class SetupBridge:
    """Local-only setup methods exposed through pywebview's JS bridge."""

    def __init__(self, connection: APIConnection, packaged: bool, root: Path | None = None) -> None:
        self.connection = connection
        self.packaged = packaged
        self._root_override = root
        self.root = root or app_data_dir()
        self.state_path = self.root / "config" / "setup-state.json"
        self.log_path = app_log_dir(root) / "setup.log"
        self.window: Any = None
        self.swap_process: subprocess.Popen[Any] | None = None
        self.swap_api_url: str | None = None
        self.runtime_error: str | None = None

    def attach_window(self, window: Any) -> None:
        self.window = window

    def _progress(self, message: str) -> None:
        if self.window is None:
            return
        try:
            self.window.evaluate_js(f"window.setupProgress({json.dumps(message)})")
        except Exception:
            pass

    def _check_progress(self, check: SystemCheckResult) -> None:
        if self.window is None:
            return
        try:
            payload = json.dumps({
                "key": check.key,
                "label": check.label,
                "status": check.status,
                "message": check.message,
                "optional": check.optional,
                "fix_available": check.fix_available,
            }, ensure_ascii=True)
            self.window.evaluate_js(f"window.setupCheckUpdate({payload})")
        except Exception:
            pass

    def _state(self) -> dict[str, Any]:
        try:
            value = json.loads(self.state_path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _report(self) -> dict[str, Any]:
        report = run_system_check(self._root_override, progress=self._check_progress)
        state = self._state()
        checks = {check.key: check for check in report.checks}
        report_data = report.as_dict()
        if self.runtime_error:
            report_data["continue_enabled"] = False
            report_data["checks"] = [
                {**item, "status": "fail", "message": self.runtime_error} if item["key"] == "llama_swap" else item
                for item in report_data["checks"]
            ]
        return {
            "report": report_data,
            "embedding_skipped": bool(state.get("embedding_skipped")),
            "degraded_embeddings": bool(state.get("degraded_embeddings")),
            "show_setup": self.packaged and (
                not state.get("completed")
                or not report.continue_enabled
                or bool(self.runtime_error)
                or (checks.get("embedding_binding") and checks["embedding_binding"].status != "pass" and not state.get("embedding_skipped"))
            ),
        }

    def get_client_config(self) -> dict[str, Any]:
        values = self._report() if self.packaged else {"degraded_embeddings": os.environ.get("CYBER_AGENT_EMBEDDING_MODE") == "hash"}
        return {"base_url": self.connection.base_url, "token": self.connection.token, **values}

    def run_check(self) -> dict[str, Any]:
        return self._report()

    def fix_check(self, key: str) -> dict[str, Any]:
        try:
            report = run_system_check(self._root_override)
            disk = next(check for check in report.checks if check.key == "disk")
            if key in {"llama_server", "llama_swap", "models"} and disk.status != "pass":
                raise RuntimeError(disk.message)
            if key == "llama_server":
                install_llama_server(self._root_override, self._progress)
                binary_dir = str(self.root / "bin")
                os.environ["PATH"] = binary_dir + os.pathsep + os.environ.get("PATH", "")
            elif key == "llama_swap":
                install_llama_swap(self._root_override, self._progress)
                self.start_runtime()
            elif key == "models":
                model_path = download_embedding_model(self._root_override, self._download_progress)
                os.environ["CYBER_AGENT_EMBEDDING_MODEL"] = str(model_path)
            elif key == "embedding_binding":
                self._progress("Installing a CPU-compatible prebuilt embedding wheel and checking that it can run…")
                ok, message, degraded = install_embedding_binding(self._root_override, self._progress)
                if degraded:
                    self._write_state({**self._state(), "embedding_skipped": True, "degraded_embeddings": True, "warning": message})
                    os.environ["CYBER_AGENT_EMBEDDING_MODE"] = "hash"
                if not ok and not degraded:
                    raise RuntimeError(message)
            else:
                raise ValueError(f"There is no automatic fix for {key}.")
            self._log(key, "pass", "Automatic setup action completed.")
            return self._report()
        except Exception as exc:
            self.runtime_error = str(exc) if key == "llama_swap" else None
            self._log(key, "fail", str(exc))
            raise RuntimeError(str(exc)) from exc

    def _download_progress(self, downloaded: int, total: int | None) -> None:
        if total:
            self._progress(f"Downloading Nomic model: {downloaded / total * 100:.0f}% ({downloaded / 1_000_000:.0f} / {total / 1_000_000:.0f} MB)")
        else:
            self._progress(f"Downloading Nomic model: {downloaded / 1_000_000:.0f} MB")

    def _write_state(self, value: dict[str, Any]) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.state_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(value, indent=2, sort_keys=True), encoding="utf-8")
        temporary.replace(self.state_path)

    def finish_setup(self, reduced: bool = False) -> dict[str, Any]:
        if not self.packaged:
            return {"degraded_embeddings": os.environ.get("CYBER_AGENT_EMBEDDING_MODE") == "hash"}
        report = run_system_check(self._root_override)
        if not report.continue_enabled:
            raise RuntimeError("Pinned GGUF files, llama-server, llama-swap, and enough disk space must be ready before continuing.")
        binding = next(check for check in report.checks if check.key == "embedding_binding")
        if binding.status != "pass" and not reduced:
            raise RuntimeError("Nomic embeddings are unavailable. Choose the explicit reduced-functionality option to continue.")
        state = self._state()
        degraded = binding.status != "pass"
        if degraded:
            if not state.get("embedding_skipped"):
                self._progress("Trying the safe prebuilt embedding runtime before enabling reduced hash retrieval…")
                installed, message, degraded = install_embedding_binding(self._root_override, self._progress)
                if installed:
                    binding_report = run_system_check(self._root_override)
                    if next(check for check in binding_report.checks if check.key == "embedding_binding").status == "pass":
                        degraded = False
                elif not degraded:
                    raise RuntimeError(message)
            if degraded:
                self._log("embedding_binding", "warning", "Explicitly enabled reduced hash embedding mode.")
        if degraded:
            state["embedding_skipped"] = True
            state["degraded_embeddings"] = True
            os.environ["CYBER_AGENT_EMBEDDING_MODE"] = "hash"
        state.update({"completed": True, "completed_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")})
        self._write_state(state)
        self.start_runtime()
        self._log("setup", "pass", "First-run checks completed." if not degraded else "First-run checks completed with explicitly enabled hash embedding fallback.")
        return {"degraded_embeddings": degraded}

    def start_runtime(self) -> None:
        """Start the pinned local llama-swap proxy after setup has passed."""
        if self.swap_process is not None and self.swap_process.poll() is None:
            if not self.swap_api_url:
                raise RuntimeError("The existing llama-swap process has no recorded health URL.")
            self._wait_for_runtime(self.swap_api_url, self.log_path.parent / "llama-swap.log")
            return
        executable = self.root / "bin" / "llama-swap.exe"
        server_binary = self.root / "bin" / "llama-server.exe"
        config = self.root / "config" / "llama-swap.yaml"
        if not executable.is_file() or not server_binary.is_file() or not config.is_file():
            raise RuntimeError("The pinned llama-server and llama-swap runtime are not installed. Fix both system checks, then continue.")
        config_dir = Path(os.environ.get("CYBER_AGENT_CONFIG_DIR", Path(__file__).parents[1] / "framework" / "config"))
        from framework.config import load_config
        from framework.llama_swap import write_swap_config
        from framework.system_check import _read_llama_runtime_selection

        app_config = load_config(config_dir, "local")
        runtime_selection = _read_llama_runtime_selection(self.root)
        write_swap_config(
            app_config,
            server_binary,
            config,
            runtime_backend=str(runtime_selection["variant"]),
        )
        parsed = urlparse(app_config.llama_server_url)
        listen = f"{parsed.hostname or '127.0.0.1'}:{parsed.port or 8080}"
        self.swap_api_url = f"http://{listen}"
        log_path = self.log_path.parent / "llama-swap.log"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("ab") as output:
            self.swap_process = subprocess.Popen(
                [str(executable), "--config", str(config), "--listen", listen],
                cwd=str(self.root), stdout=output, stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
            )
        self._wait_for_runtime(self.swap_api_url, log_path)

    def _wait_for_runtime(self, base_url: str, log_path: Path) -> None:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            process = self.swap_process
            if process is None or process.poll() is not None:
                return_code = process.returncode if process is not None else "unknown"
                self.runtime_error = f"llama-swap exited during startup (code {return_code}). Check {log_path}."
                raise RuntimeError(self.runtime_error)
            try:
                with urlopen(Request(f"{base_url.rstrip('/')}/health"), timeout=1) as response:
                    if response.status == 200:
                        self.runtime_error = None
                        return
                time.sleep(0.2)
            except OSError:
                time.sleep(0.2)
        self.runtime_error = f"llama-swap did not become ready. Check {log_path}."
        raise RuntimeError(self.runtime_error)

    def stop_runtime(self) -> None:
        process = self.swap_process
        if process is None or process.poll() is not None:
            return
        try:
            request = Request((self.swap_api_url or "http://127.0.0.1:8080") + "/api/models/unload", data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
            with urlopen(request, timeout=2):
                pass
        except OSError:
            pass
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)

    def _log(self, key: str, status: str, message: str) -> None:
        from framework.system_check import _log_setup_check

        _log_setup_check(self.log_path, key, status, message)


def _is_loopback(host: str) -> bool:
    if host.casefold() == "localhost":
        return True
    try:
        return socket.getaddrinfo(host, None)[0][4][0] in {"127.0.0.1", "::1"}
    except OSError:
        return False


def _health(url: str, timeout: float = 1.0) -> bool:
    try:
        import httpx

        return httpx.get(url.rstrip("/") + "/healthz", timeout=timeout).status_code == 200
    except Exception:
        return False


def _start_local_api(connection: APIConnection, token: str) -> tuple[Any, threading.Thread]:
    try:
        import uvicorn
        from framework.api import create_app
        from framework.bootstrap import build_orchestrator
        from framework.config import load_config
        from framework.orchestrator import EventLogger, TaskStore
    except ImportError as exc:
        raise RuntimeError("The local backend dependencies are missing. Repair the packaged installation, then restart the app.") from exc

    config_dir = Path(os.environ.get("CYBER_AGENT_CONFIG_DIR", Path(__file__).parents[1] / "framework" / "config"))
    config = load_config(config_dir, "local")
    config.data_dir.mkdir(parents=True, exist_ok=True)
    model_pin = config.auxiliary_models.get("nomic_embedding", {})
    model_path = model_pin.get("path")
    if isinstance(model_path, Path) and model_path.is_file():
        os.environ.setdefault("CYBER_AGENT_EMBEDDING_MODEL", str(model_path))
    event_logger = EventLogger(config.data_dir / "eval_logs.db")
    orchestrator = build_orchestrator(config, event_logger)
    app = create_app(orchestrator, TaskStore(config.data_dir / "tasks.db"), expected_token=token, rate_limit=config.rate_limit, pipelines=config.pipelines)
    parsed = urlparse(connection.base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 8000
    server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_level="warning", access_log=False))
    worker = threading.Thread(target=server.run, name="cyber-agent-api", daemon=True)
    worker.start()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and worker.is_alive():
        if _health(connection.base_url, timeout=0.5):
            return server, worker
        time.sleep(0.1)
    server.should_exit = True
    raise RuntimeError("The local agent backend did not start. Check the setup log and model service, then restart the app.")


def main() -> Any:
    try:
        import webview
    except ImportError as exc:
        raise RuntimeError("Desktop UI support requires the packaged pywebview component. Repair or reinstall the app.") from exc

    try:
        connection = load_connection()
    except ValueError as exc:
        raise RuntimeError(f"Backend settings are invalid: {exc}") from exc
    token = connection.token or secrets.token_urlsafe(32)
    packaged = bool(getattr(sys, "frozen", False))
    parsed = urlparse(connection.base_url)
    if not parsed.hostname or not _is_loopback(parsed.hostname):
        raise RuntimeError("The desktop GUI must connect to a backend on this computer. Use the TUI over SSH for remote access to a local host.")
    if packaged:
        state_path = app_data_dir() / "config" / "setup-state.json"
        try:
            setup_state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            setup_state = {}
        if setup_state.get("degraded_embeddings"):
            os.environ["CYBER_AGENT_EMBEDDING_MODE"] = "hash"
    reachable = _health(connection.base_url)
    if reachable and not connection.token:
        raise RuntimeError("The configured backend is already running, but CYBER_AGENT_TOKEN is not set. Configure the same token used by that backend.")
    if not reachable:
        parsed = urlparse(connection.base_url)
        if not parsed.hostname or not _is_loopback(parsed.hostname):
            raise RuntimeError(f"Cannot reach the configured local backend at {connection.base_url}. Check the backend settings or start the API on this computer.")
        server, thread = _start_local_api(connection, token)
    else:
        server = thread = None

    bridge = SetupBridge(APIConnection(connection.base_url, token, connection.timeout_seconds), packaged)
    if packaged and bridge._state().get("completed"):
        try:
            bridge.start_runtime()
        except (OSError, RuntimeError):
            # The setup screen receives the plain-language runtime error and can retry.
            pass
    window = webview.create_window("Project Leon Framework", connection.base_url + "/", width=1100, height=750, min_size=(360, 480), js_api=bridge)
    bridge.attach_window(window)
    if server is not None:
        window.events.closed += lambda: (setattr(server, "should_exit", True), bridge.stop_runtime())
    result = webview.start()
    if server is not None:
        server.should_exit = True
        thread.join(timeout=5)
    bridge.stop_runtime()
    return result


if __name__ == "__main__":
    main()
