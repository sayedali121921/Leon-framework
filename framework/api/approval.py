"""Thread-safe human approval checkpoints for background task runners."""

from __future__ import annotations

import threading
from typing import Any, Callable

from framework.orchestrator import TaskStore


class TaskRejected(RuntimeError):
    """Raised inside a task runner when its checkpoint is rejected."""


class TaskInterrupted(RuntimeError):
    """Raised when service shutdown interrupts a task waiting for approval."""


class ApprovalUnavailable(RuntimeError):
    """No unresolved checkpoint exists for the requested task."""


class ApprovalGate:
    def __init__(
        self,
        task_store: TaskStore,
        publish: Callable[[str, str, dict[str, Any]], None],
        timeout_seconds: float = 8 * 60 * 60,
    ) -> None:
        self.task_store = task_store
        self.publish = publish
        self.timeout_seconds = timeout_seconds
        self._lock = threading.Lock()
        self._pending: dict[str, dict[str, Any]] = {}
        self._checkpoint_locks: dict[str, tuple[threading.Lock, int]] = {}
        self._interrupted = threading.Event()

    def checkpoint(
        self,
        task_id: str,
        description: str,
        risk: str,
        idempotent: bool,
    ) -> None:
        """Pause the runner until a client explicitly approves or rejects."""
        if risk not in {"low", "medium", "high"}:
            raise ValueError("risk must be low, medium, or high")
        ready = threading.Event()
        decision: dict[str, Any] = {"event": ready, "decision": None}
        checkpoint = {
            "description": description,
            "risk": risk,
            "idempotent": bool(idempotent),
            "auto_approvable": risk == "low" and bool(idempotent),
        }
        with self._lock:
            checkpoint_lock, users = self._checkpoint_locks.get(task_id, (threading.Lock(), 0))
            self._checkpoint_locks[task_id] = (checkpoint_lock, users + 1)
        checkpoint_lock.acquire()
        try:
            if self._interrupted.is_set():
                raise TaskInterrupted("task was interrupted while the service was shutting down")
            with self._lock:
                self._pending[task_id] = {**checkpoint, **decision}
            self.task_store.update(task_id, "pending_approval")
            self.publish(task_id, "approval_required", checkpoint)
            if not ready.wait(self.timeout_seconds):
                with self._lock:
                    self._pending.pop(task_id, None)
                self.task_store.update(task_id, "timed_out", {"status": "timed_out", "error": "approval timed out"})
                raise TimeoutError("human approval timed out")
            with self._lock:
                resolved = self._pending.pop(task_id, {})
            if resolved.get("decision") == "interrupt":
                raise TaskInterrupted("task was interrupted while the service was shutting down")
            if resolved.get("decision") != "approve":
                raise TaskRejected("human approval was rejected")
            self.task_store.update(task_id, "running")
            self.publish(task_id, "approval_granted", checkpoint)
        finally:
            checkpoint_lock.release()
            with self._lock:
                _lock, remaining = self._checkpoint_locks[task_id]
                if remaining == 1:
                    del self._checkpoint_locks[task_id]
                else:
                    self._checkpoint_locks[task_id] = (_lock, remaining - 1)

    def resolve(self, task_id: str, decision: str, auto_safe: bool = False) -> dict[str, Any]:
        if decision not in {"approve", "reject"}:
            raise ValueError("decision must be approve or reject")
        with self._lock:
            pending = self._pending.get(task_id)
            if pending is None or pending["event"].is_set():
                raise ApprovalUnavailable(task_id)
            if auto_safe and (decision != "approve" or not pending["auto_approvable"]):
                raise PermissionError("automatic approval is limited to low-risk idempotent checkpoints")
            pending["decision"] = decision
            pending["event"].set()
            result = {key: value for key, value in pending.items() if key not in {"event", "decision"}}
        self.publish(task_id, f"approval_{decision}d" if decision == "approve" else "approval_rejected", result)
        return result

    def list_pending_approvals(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            return {
                task_id: {key: value for key, value in detail.items() if key not in {"event", "decision"}}
                for task_id, detail in self._pending.items()
            }

    def interrupt_pending(self) -> int:
        """Wake approval waiters during shutdown without treating it as rejection."""
        self._interrupted.set()
        interrupted = 0
        with self._lock:
            for pending in self._pending.values():
                if not pending["event"].is_set():
                    pending["decision"] = "interrupt"
                    pending["event"].set()
                    interrupted += 1
        return interrupted
