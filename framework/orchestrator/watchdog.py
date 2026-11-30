"""Deterministic loop and retry limits for agent tool calls."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .task_state import TaskStateStore


class WatchdogBlocked(RuntimeError):
    """A proposed command exceeded a configured watchdog limit."""


class Watchdog:
    def __init__(self, max_command_retries: int = 3, repetition_window: int = 5) -> None:
        if max_command_retries < 0 or repetition_window < 3:
            raise ValueError("max_command_retries must be non-negative and repetition_window at least 3")
        self.max_command_retries = max_command_retries
        self.repetition_window = repetition_window

    @staticmethod
    def command_signature(tool: str, payload: dict[str, Any]) -> str:
        encoded = json.dumps({"tool": tool, "payload": payload}, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def authorize_command(
        self,
        store: TaskStateStore | None,
        task_id: str | None,
        agent: str,
        tool: str,
        payload: dict[str, Any],
    ) -> str:
        signature = self.command_signature(tool, payload)
        if store is None or task_id is None:
            return signature
        history = store.get_task_state(task_id)
        attempts = [
            event for event in history
            if event["event_type"] == "command_issued"
            and event.get("metadata", {}).get("signature") == signature
        ]
        reason = None
        if len(attempts) > self.max_command_retries:
            reason = f"command retry limit exceeded ({self.max_command_retries})"
        else:
            recent = [
                event for event in history[-self.repetition_window:]
                if event["event_type"] == "command_result"
                and event.get("metadata", {}).get("signature") == signature
            ]
            if len(attempts) >= 2 and len(recent) >= 2:
                results = [event.get("metadata", {}).get("result_digest") for event in recent[-2:]]
                if results[0] is not None and results[0] == results[1]:
                    reason = "repeated command returned no new information"
        if reason:
            store.log_event(task_id, "watchdog", "watchdog_triggered", reason, {
                "agent": agent, "tool": tool, "signature": signature,
            })
            raise WatchdogBlocked(reason)
        store.log_event(task_id, agent, "command_issued", f"{tool} command proposed", {
            "tool": tool, "signature": signature,
        })
        return signature

    @staticmethod
    def record_result(
        store: TaskStateStore | None,
        task_id: str | None,
        agent: str,
        tool: str,
        signature: str,
        result: dict[str, Any],
    ) -> None:
        if store is None or task_id is None:
            return
        encoded = json.dumps(result, sort_keys=True, ensure_ascii=False)
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        store.log_event(task_id, agent, "command_result", encoded, {
            "tool": tool, "signature": signature, "result_digest": digest,
        })
