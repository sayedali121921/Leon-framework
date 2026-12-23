"""Small HTTP/WebSocket client shared by every operator interface."""

from __future__ import annotations

import threading
from typing import Any, Iterator
from urllib.parse import urlencode

import httpx

from .connection import APIConnection, load_connection


class APIUnavailable(RuntimeError):
    """The shared control API could not be reached or returned an error."""


class APIClient:
    def __init__(self, connection: APIConnection | None = None) -> None:
        self.connection = connection or load_connection()
        if not self.connection.token:
            raise APIUnavailable("Backend token is not set. Configure CYBER_AGENT_TOKEN, then reconnect.")
        self._http = httpx.Client(
            base_url=self.connection.base_url,
            headers={"X-Token": self.connection.token},
            timeout=self.connection.timeout_seconds,
        )

    def close(self) -> None:
        self._http.close()

    def _send_api_request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            response = self._http.request(method, path, **kwargs)
            if response.is_error:
                try:
                    detail = response.json().get("detail", "")
                except (ValueError, AttributeError):
                    detail = ""
                raise APIUnavailable(f"Backend returned {response.status_code}: {detail or 'request failed'}")
            return response.json()
        except httpx.ConnectError as exc:
            raise APIUnavailable(f"Cannot reach the agent backend at {self.connection.base_url}. Start it or check the shared backend settings.") from exc
        except httpx.TimeoutException as exc:
            raise APIUnavailable("The agent backend did not respond in time. Check its status and try again.") from exc
        except httpx.HTTPError as exc:
            raise APIUnavailable(f"The request to the agent backend failed: {exc}") from exc

    def submit_task(self, task: str, target: str, preset: str | None = None, safe_mode: bool = True) -> dict[str, Any]:
        return self._send_api_request("POST", "/task", json={"task": task, "target": target, "preset": preset, "safe_mode": safe_mode})

    def get_backend_status(self) -> dict[str, Any]:
        return self._send_api_request("GET", "/status")

    def get_task_status(self, task_id: str) -> dict[str, Any]:
        return self._send_api_request("GET", f"/task/{task_id}/status")

    def get_task_record(self, task_id: str) -> dict[str, Any]:
        return self._send_api_request("GET", f"/task/{task_id}")

    def list_task_history(self, last: int = 50, target: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"last": last}
        if target:
            params["target"] = target
        return self._send_api_request("GET", "/history", params=params)

    def get_task_logs(self, task_id: str) -> dict[str, Any]:
        return self._send_api_request("GET", f"/history/{task_id}/logs")

    def approve_task(self, task_id: str, auto_safe: bool = False) -> dict[str, Any]:
        return self._send_api_request("POST", f"/approve/{task_id}", params={"auto_safe": str(auto_safe).lower()})

    def reject_task(self, task_id: str) -> dict[str, Any]:
        return self._send_api_request("POST", f"/reject/{task_id}")

    def stream_task_events(
        self, task_id: str | None = None, *, stop_event: threading.Event | None = None,
    ) -> Iterator[dict[str, Any]]:
        if stop_event is not None and stop_event.is_set():
            return
        try:
            from websockets.sync.client import connect
        except ImportError as exc:
            raise APIUnavailable("Live events need the websocket client dependency; reinstall the interface extras.") from exc
        url = self.connection.websocket_url + "/stream"
        ticket = self._send_api_request("POST", "/stream-ticket").get("ticket")
        if not isinstance(ticket, str) or not ticket:
            raise APIUnavailable("The backend did not issue a WebSocket access ticket.")
        params = {"ticket": ticket}
        if task_id:
            params["task_id"] = task_id
        try:
            with connect(url + "?" + urlencode(params), open_timeout=self.connection.timeout_seconds) as socket:
                while stop_event is None or not stop_event.is_set():
                    import json

                    try:
                        message = socket.recv(timeout=0.5)
                    except TimeoutError:
                        continue
                    yield json.loads(message)
        except (OSError, TimeoutError) as exc:
            raise APIUnavailable(f"Live event connection to {self.connection.base_url} was lost.") from exc
        except Exception as exc:
            raise APIUnavailable(f"Live event connection to {self.connection.base_url} was lost: {exc}") from exc
