"""Resolve the backend address from one shared YAML file and environment."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import os
from pathlib import Path
from urllib.parse import urlparse

import yaml


def _require_loopback_url(value: str) -> None:
    parsed = urlparse(value)
    if parsed.scheme != "http" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("the backend must use an unauthenticated local HTTP URL")
    try:
        loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        loopback = parsed.hostname.casefold() == "localhost"
    if not loopback:
        raise ValueError("the backend must run on this computer (use localhost or a loopback IP)")


@dataclass(frozen=True)
class APIConnection:
    base_url: str
    token: str | None
    timeout_seconds: float = 10.0

    @property
    def websocket_url(self) -> str:
        return "wss://" + self.base_url[8:] if self.base_url.startswith("https://") else "ws://" + self.base_url[7:]


def load_connection(
    host: str | None = None,
    port: int | None = None,
    token: str | None = None,
    config_path: str | Path | None = None,
) -> APIConnection:
    """Read endpoint defaults once; CLI flags and environment override the file."""
    path = Path(config_path or os.environ.get("CYBER_AGENT_API_CONFIG", Path(__file__).parents[1] / "config" / "interface.yaml"))
    try:
        config = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else {}
    except (OSError, yaml.YAMLError) as exc:
        raise ValueError(f"Could not read backend settings at {path}: {exc}") from exc
    if not isinstance(config, dict):
        raise ValueError(f"Backend settings at {path} must contain a YAML mapping")

    url = os.environ.get("CYBER_AGENT_API_URL")
    selected_host = host or os.environ.get("CYBER_AGENT_API_HOST") or config.get("host", "127.0.0.1")
    selected_port = port or int(os.environ.get("CYBER_AGENT_API_PORT", config.get("port", 8000)))
    timeout = float(os.environ.get("CYBER_AGENT_API_TIMEOUT", config.get("timeout_seconds", 10)))
    secret = token or os.environ.get("CYBER_AGENT_TOKEN")
    if url:
        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("CYBER_AGENT_API_URL must be an http or https URL")
        base_url = url.rstrip("/")
        _require_loopback_url(base_url)
    else:
        if not isinstance(selected_host, str) or not selected_host.strip():
            raise ValueError("Backend host is empty; set CYBER_AGENT_API_HOST or edit interface.yaml")
        if not 1 <= selected_port <= 65535 or timeout <= 0:
            raise ValueError("Backend port and timeout must be positive and valid")
        if "://" in selected_host:
            raise ValueError("Use CYBER_AGENT_API_URL to set a URL with a scheme")
        selected_host = selected_host.strip().strip("[]")
        if ":" in selected_host:
            selected_host = f"[{selected_host}]"
        base_url = f"http://{selected_host}:{selected_port}"
        _require_loopback_url(base_url)
    return APIConnection(base_url=base_url, token=secret, timeout_seconds=timeout)
