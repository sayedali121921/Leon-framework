"""Start the pywebview operator client and, for packaged builds, setup wizard."""

from __future__ import annotations

import json
import os
from pathlib import Path
import secrets
import socket
import sys
import threading
import time
from dataclasses import replace
from typing import Any
from urllib.parse import urlparse

from framework.interface.connection import APIConnection, load_connection
from framework.system_check import (
    CheckItem,
    app_data_dir,
    download_embedding_model,
    install_embedding_binding,
    install_llama_server,
    run_system_check,
)


class SetupBridge:
    """Local-only setup methods exposed through pywebview's JS bridge."""

    def __init__(self, connection: APIConnection, packaged: bool, root: Path | None = None) -> None:
        self.connection = connection
        self.packaged = packaged
        self.root = root or app_data_dir()
        self.state_path = self.root / "config" / "setup-state.json"
        self.log_path = self.root / "logs" / "setup.log"
        self.window: Any = None

    def attach_window(self, window: Any) -> None:
        self.window = window

    def _progress(self, message: str) -> None:
        if self.window is None:
            return
        try:
            self.window.evaluate_js(f"window.setupProgress({json.dumps(message)})")
        except Exception:
            pass

    def _check_progress(self, check: CheckItem) -> None:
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
        report = run_system_check(self.root, progress=self._check_progress)
        state = self._state()
        checks = {check.key: check for check in report.checks}
        return {
            "report": report.as_dict(),
            "embedding_skipped": bool(state.get("embedding_skipped")),
            "degraded_embeddings": bool(state.get("degraded_embeddings")),
            "show_setup": self.packaged and (
                not state.get("completed")
                or not report.continue_enabled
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
            report = run_system_check(self.root)
            disk = next(check for check in report.checks if check.key == "disk")
            if key in {"llama_server", "models"} and disk.status != "pass":
                raise RuntimeError(disk.message)
            if key == "llama_server":
                install_llama_server(self.root, self._progress)
                binary_dir = str(self.root / "bin")
                os.environ["PATH"] = binary_dir + os.pathsep + os.environ.get("PATH", "")
            elif key == "models":
                download_embedding_model(self.root, self._download_progress)
                os.environ["CYBER_AGENT_EMBEDDING_MODEL"] = str(self.root / "models" / "nomic-embed-text-v1.5.Q4_K_M.gguf")
            elif key == "embedding_binding":
                self._progress("Installing a CPU-compatible prebuilt embedding wheel and checking that it can run…")
                ok, message, degraded = install_embedding_binding(self.root, self._progress)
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
        report = run_system_check(self.root)
        if not report.continue_enabled:
            raise RuntimeError("llama-server, the required model, and enough download disk space must be ready before continuing.")
        binding = next(check for check in report.checks if check.key == "embedding_binding")
        if binding.status != "pass" and not reduced:
            raise RuntimeError("Nomic embeddings are unavailable. Choose the explicit reduced-functionality option to continue.")
        state = self._state()
        degraded = binding.status != "pass"
        if degraded:
            if not state.get("embedding_skipped"):
                self._progress("Trying the safe prebuilt embedding runtime before enabling reduced hash retrieval…")
                installed, message, degraded = install_embedding_binding(self.root, self._progress)
                if installed:
                    binding_report = run_system_check(self.root)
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
        self._log("setup", "pass", "First-run checks completed." if not degraded else "First-run checks completed with explicitly enabled hash embedding fallback.")
        return {"degraded_embeddings": degraded}

    def _log(self, key: str, status: str, message: str) -> None:
        from framework.system_check import _log

        _log(self.log_path, key, status, message)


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
    app_root = app_data_dir()
    config = replace(config, data_dir=app_root / "data")
    config.data_dir.mkdir(parents=True, exist_ok=True)
    model_path = app_root / "models" / "nomic-embed-text-v1.5.Q4_K_M.gguf"
    if model_path.is_file():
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
    window = webview.create_window("Project Leon Framework", connection.base_url + "/", width=1100, height=750, min_size=(760, 520), js_api=bridge)
    bridge.attach_window(window)
    if server is not None:
        window.events.closed += lambda: setattr(server, "should_exit", True)
    result = webview.start()
    if server is not None:
        server.should_exit = True
        thread.join(timeout=5)
    return result


if __name__ == "__main__":
    main()
