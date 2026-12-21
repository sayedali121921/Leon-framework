"""SSH-friendly terminal client backed only by the shared HTTP API."""

from __future__ import annotations

import json
import argparse
import os
import threading
import time
from typing import Any

from .api_client import APIUnavailable, APIClient
from .connection import load_connection


def _validate_target_scope(value: str) -> str:
    value = value.strip()
    if not value or len(value) > 2048:
        raise ValueError("Enter a target or scope (up to 2048 characters).")
    if "*" in value or value.casefold() in {"all", "any", "anywhere", "0.0.0.0", "0.0.0.0/0", "::", "::/0"}:
        raise ValueError("Wildcard or unrestricted targets are not allowed.")
    return value


def build_app():
    try:
        from textual import on
        from textual.app import App, ComposeResult
        from textual.binding import Binding
        from textual.containers import Horizontal, Vertical
        from textual.screen import ModalScreen, Screen
        from textual.widgets import Button, Footer, Header, Input, Label, OptionList, RichLog, Select, Static, TextArea
        from textual.widgets.option_list import Option
    except ImportError as exc:
        raise RuntimeError("TUI support requires `pip install .[tui]`.") from exc

    class ApprovalScreen(ModalScreen[tuple[str, str] | None]):
        BINDINGS = [Binding("y", "approve", "Approve"), Binding("n", "reject", "Reject"), Binding("escape", "reject", "Reject")]

        def __init__(self, task_id: str, description: str, risk: str, idempotent: bool):
            super().__init__()
            self.task_id, self.description, self.risk, self.idempotent = task_id, description, risk, idempotent

        def compose(self) -> ComposeResult:
            with Vertical(id="approval-box"):
                yield Label("Approval required", id="approval-title")
                yield Static(f"Task ID: {self.task_id}", id="approval-task-id")
                yield Static(self.description, id="approval-description")
                yield Static(f"Risk: {self.risk} · Idempotent: {'yes' if self.idempotent else 'no'}")
                yield Static("Press y to approve or n to reject. Other input is blocked.")
                with Horizontal():
                    yield Button("Approve (y)", id="approve", variant="success")
                    yield Button("Reject (n)", id="reject", variant="error")

        def action_approve(self) -> None:
            self.dismiss((self.task_id, "approve"))

        def action_reject(self) -> None:
            self.dismiss((self.task_id, "reject"))

        @on(Button.Pressed, "#approve")
        def approve_button(self) -> None:
            self.action_approve()

        @on(Button.Pressed, "#reject")
        def reject_button(self) -> None:
            self.action_reject()

    class HistoryScreen(Screen):
        BINDINGS = [Binding("escape", "app.pop_screen", "Back")]

        def compose(self) -> ComposeResult:
            with Vertical():
                yield Label("Session history", id="history-title")
                yield OptionList(id="history-list")
                yield Static("Select a task to reopen its logs. Press Escape to return.")

    class CyberAgentTUI(App):
        TITLE = "LEON / FIELD CONSOLE"
        CSS = """
        Screen { layout: vertical; background: #101820; color: #e8eef2; }
        Header { background: #172630; color: #e8eef2; }
        Footer { background: #172630; color: #a8b7bf; }
        #brand { height: 1; padding-left: 1; color: #58d6c3; text-style: bold; }
        #status { height: 3; margin: 0 1; border: round #38505b; padding: 0 1; background: #172630; color: #e8eef2; }
        #activity { height: 2; margin: 0 1; border: round #31594f; padding: 0 1; background: #152923; color: #c8f2e8; }
        #logs { height: 1fr; min-height: 4; margin: 0 1; border: round #2b414b; padding: 0 1; background: #111d25; color: #dce6eb; scrollbar-color: #45616c; }
        #form { height: auto; margin: 0 1; border: round #38505b; padding: 0 1; background: #172630; }
        #target, #preset { width: 1fr; }
        #target, #preset, #task { background: #101820; color: #e8eef2; border: round #405762; }
        #task { height: 3; }
        #form-row { height: 3; }
        #notice { height: 1; padding-left: 2; color: #f0c477; }
        Button { min-width: 16; border: none; background: #263c46; color: #e8eef2; }
        Button:focus { border: tall #58d6c3; }
        Button.-primary { background: #278f83; color: #071c1a; text-style: bold; }
        Button.-success { background: #25766c; color: #f3fffc; text-style: bold; }
        Button.-warning { background: #775a2d; color: #fff4dc; text-style: bold; }
        Button.-error { background: #754344; color: #fff0ef; text-style: bold; }
        #approval-box { width: 80%; height: auto; max-height: 85%; margin: 2 0; padding: 1 2; border: thick #f0c477; background: #1b2b34; align: center middle; }
        #approval-title { text-style: bold; color: #f0c477; }
        #approval-task-id { color: #58d6c3; text-style: bold; }
        #approval-description { color: #e8eef2; }
        #history-title { text-style: bold; color: #58d6c3; }
        """
        BINDINGS = [
            Binding("d", "toggle_details", "Raw details"),
            Binding("h", "show_history", "History"),
            Binding("s", "toggle_safe", "Safe Mode"),
            Binding("ctrl+c", "quit", "Quit", priority=True),
        ]

        def __init__(self, connection=None):
            super().__init__()
            self.client = APIClient(connection or load_connection())
            self.details = False
            self.safe_mode = True
            self.task_id: str | None = None
            self._stream_thread: threading.Thread | None = None
            self._stop = threading.Event()
            self._status_request_lock = threading.Lock()
            self._pending_task: str | None = None
            self._approval_sent: set[str] = set()

        def compose(self) -> ComposeResult:
            yield Header()
            yield Static("LEON  /  FIELD CONSOLE  ·  Local security workspace", id="brand")
            yield Static("Connecting to backend…", id="status")
            yield Static("No task selected. Submit a task or open one from history.", id="activity")
            yield Static("SAFE MODE ON | d details | h history | s safety mode | Ctrl+C quit", id="notice")
            yield RichLog(id="logs", wrap=True, markup=False, highlight=False)
            with Vertical(id="form"):
                with Horizontal(id="form-row"):
                    yield Input(placeholder="Target or scope (required)", id="target")
                    yield Select([("General task", ""), ("Web", "web"), ("Crypto", "crypto"), ("Pwn", "pwn"), ("Forensics", "forensics")], value="", id="preset", prompt="Preset")
                yield TextArea(id="task", soft_wrap=True)
                with Horizontal():
                    yield Button("Submit task", id="submit", variant="primary")
                    yield Button("History", id="history")
            yield Footer()

        def on_mount(self) -> None:
            self._append("Connecting to the agent backend…")
            self.set_interval(2.5, self._refresh_status)
            self._refresh_status()
            self._stream_thread = threading.Thread(target=self._stream_events, name="agenttui-stream", daemon=True)
            self._stream_thread.start()

        def _append(self, message: str, raw: Any | None = None) -> None:
            try:
                log = self.query_one("#logs", RichLog)
                log.write(message)
                if self.details and raw is not None:
                    log.write(json.dumps(raw, indent=2, sort_keys=True, default=str))
            except Exception:
                pass

        def _stream_events(self) -> None:
            while not self._stop.is_set():
                try:
                    for event in self.client.stream_task_events(self.task_id, stop_event=self._stop):
                        if self._stop.is_set():
                            break
                        if not self.task_id or event.get("task_id") != self.task_id:
                            continue
                        self.call_from_thread(self._set_stream_state, "Live")
                        self.call_from_thread(self._append, f"{event.get('timestamp', '')}  {event.get('message', 'Task activity recorded.')}", event.get("raw"))
                        self.call_from_thread(self._set_activity, event.get("message", "Task activity recorded."))
                        if event.get("type") == "approval_required":
                            self.call_from_thread(self._refresh_status)
                except Exception:
                    if self._stop.is_set():
                        return
                    self.call_from_thread(self._set_stream_state, "Reconnecting…")
                    self._stop.wait(1.0)

        def _set_stream_state(self, state: str) -> None:
            try:
                label = self.query_one("#notice", Static)
                label.update("SAFE MODE " + ("ON" if self.safe_mode else "OFF") + " | Live feed: " + state + " | d details | h history | s safety")
            except Exception:
                pass

        def _refresh_status(self) -> None:
            if not self._status_request_lock.acquire(blocking=False):
                return

            def request():
                try:
                    status = self.client.get_backend_status()
                    resources = status.get("resources") or {}
                    running = status.get("running_tasks") or []
                    text = (
                        f"Backend connected · Agent: {status.get('active_agent') or 'idle'} · "
                        f"RAM: {resources.get('ram_used_gb') or '?'} / {resources.get('ram_total_gb') or '?'} GB · "
                        f"VRAM: {resources.get('vram_used_gb') or '?'} / {resources.get('vram_total_gb') or '?'} GB · "
                        f"Running: {len(running)} · Safe Mode: {'ON' if self.safe_mode else 'OFF'}"
                    )
                    if status.get("degraded_embeddings"):
                        text = "WARNING: reduced hash retrieval is active · " + text
                    elif not status.get("degraded_embeddings"):
                        self.call_from_thread(self._set_stream_state, "Live" if self._stream_thread and self._stream_thread.is_alive() else "Reconnecting…")
                    self.call_from_thread(self._set_status, text)
                    pending_tasks = [
                        task for task in running
                        if task.get("status") == "pending_approval" and task.get("approval")
                    ]
                    pending_ids = {str(task["task_id"]) for task in pending_tasks}
                    self._approval_sent.intersection_update(pending_ids)
                    pending = next(
                        (task for task in pending_tasks if str(task["task_id"]) not in self._approval_sent),
                        None,
                    )
                    if pending and self._pending_task is None:
                        self.call_from_thread(self._show_approval, pending)
                except APIUnavailable as exc:
                    self.call_from_thread(self._set_status, f"Backend unavailable: {exc}")
                except Exception as exc:
                    self.call_from_thread(self._set_status, f"Could not read backend status: {exc}")
                finally:
                    self._status_request_lock.release()
            threading.Thread(target=request, name="agenttui-status", daemon=True).start()

        def _set_status(self, text: str) -> None:
            self.query_one("#status", Static).update(text)

        def _set_activity(self, text: str) -> None:
            self.query_one("#activity", Static).update(f"Current activity: {text}")

        def _show_approval(self, task: dict[str, Any]) -> None:
            if self._pending_task is not None:
                return
            approval = task.get("approval") or {}
            task_id = str(task["task_id"])
            self.task_id = task_id
            self._pending_task = task_id
            self.push_screen(ApprovalScreen(task_id, str(approval.get("description", "Review this task step.")), str(approval.get("risk", "unknown")), approval.get("idempotent") is True), self._approval_result)

        def _approval_result(self, decision: tuple[str, str] | None) -> None:
            if not decision:
                return
            task_id, action = decision
            def request():
                try:
                    result = self.client.approve_task(task_id) if action == "approve" else self.client.reject_task(task_id)
                    self.call_from_thread(self._finish_approval, task_id, f"Checkpoint {result.get('status')}; task {task_id}.", True)
                except APIUnavailable as exc:
                    self.call_from_thread(self._finish_approval, task_id, f"Approval could not be sent: {exc}", False)
                except Exception as exc:
                    self.call_from_thread(self._finish_approval, task_id, f"Approval failed: {exc}", False)
            threading.Thread(target=request, name="agenttui-approval", daemon=True).start()

        def _finish_approval(self, task_id: str, message: str, accepted: bool) -> None:
            self._append(message)
            if accepted:
                self._approval_sent.add(task_id)
            else:
                self._approval_sent.discard(task_id)
            if self._pending_task == task_id:
                self._pending_task = None
            self._refresh_status()

        @on(Button.Pressed, "#submit")
        def submit_task(self) -> None:
            try:
                target = _validate_target_scope(self.query_one("#target", Input).value)
                description = self.query_one("#task", TextArea).text.strip()
                if not description:
                    raise ValueError("Enter a task description.")
                preset = self.query_one("#preset", Select).value
                if preset is Select.BLANK:
                    preset = ""
                result = self.client.submit_task(description, target, str(preset) or None, self.safe_mode)
                self.task_id = result["task_id"]
                self.query_one("#logs", RichLog).clear()
                self._set_activity("Task submitted; waiting for the first progress event.")
                self._append(f"Task submitted: {self.task_id}")
                self._refresh_status()
            except (ValueError, APIUnavailable) as exc:
                self._append(str(exc))

        @on(Button.Pressed, "#history")
        def history_button(self) -> None:
            self.action_show_history()

        def action_show_history(self) -> None:
            self.push_screen(HistoryScreen())
            def load():
                try:
                    records = self.client.list_task_history(100)
                    self.call_from_thread(self._render_history, records)
                except APIUnavailable as exc:
                    self.call_from_thread(self._append, f"History unavailable: {exc}")
                    self.call_from_thread(self.pop_screen)
            threading.Thread(target=load, name="agenttui-history", daemon=True).start()

        def _render_history(self, records: list[dict[str, Any]]) -> None:
            option_list = self.query_one("#history-list", OptionList)
            option_list.clear_options()
            for item in records:
                title = f"{item.get('status')} · {item.get('target')} · {item.get('description')}"
                option_list.add_option(Option(title, id=item["task_id"]))

        @on(OptionList.OptionSelected, "#history-list")
        def select_history(self, event: OptionList.OptionSelected) -> None:
            task_id = event.option.id
            if not task_id:
                return
            self.pop_screen()
            def load():
                try:
                    result = self.client.get_task_logs(task_id)
                    self.call_from_thread(self._render_logs, result.get("events", []), task_id)
                except APIUnavailable as exc:
                    self.call_from_thread(self._append, f"Task logs unavailable: {exc}")
            threading.Thread(target=load, name="agenttui-logs", daemon=True).start()

        def _render_logs(self, events: list[dict[str, Any]], task_id: str) -> None:
            self.task_id = task_id
            self.query_one("#logs", RichLog).clear()
            for event in events:
                self._append(f"{event.get('timestamp', '')}  {event.get('message', 'Task activity recorded.')}", event.get("raw"))
            if events:
                self._set_activity(events[-1].get("message", "Task activity recorded."))

        def action_toggle_details(self) -> None:
            self.details = not self.details
            self._set_stream_state("Live" if self.details else "Live; raw details hidden")

        def action_toggle_safe(self) -> None:
            if self.safe_mode:
                self.push_screen(ConfirmScreen("Turn Safe Mode off for future tasks?"), self._safe_confirmation)
            else:
                self.safe_mode = True
                self._refresh_status()

        def _safe_confirmation(self, accepted: bool | None) -> None:
            if accepted:
                self.safe_mode = False
            self._refresh_status()

        def on_unmount(self) -> None:
            self._stop.set()
            self.client.close()
            if self._stream_thread is not None:
                self._stream_thread.join(timeout=1)

    class ConfirmScreen(ModalScreen[bool]):
        BINDINGS = [Binding("y", "yes", "Confirm"), Binding("n", "no", "Cancel"), Binding("escape", "no", "Cancel")]

        def __init__(self, message: str):
            super().__init__()
            self.message = message

        def compose(self) -> ComposeResult:
            with Vertical(id="approval-box"):
                yield Static(self.message)
                with Horizontal():
                    yield Button("Yes (y)", id="confirm", variant="warning")
                    yield Button("Cancel (n)", id="cancel")

        def action_yes(self) -> None:
            self.dismiss(True)

        def action_no(self) -> None:
            self.dismiss(False)

        @on(Button.Pressed, "#confirm")
        def confirm_button(self) -> None:
            self.action_yes()

        @on(Button.Pressed, "#cancel")
        def cancel_button(self) -> None:
            self.action_no()

    return CyberAgentTUI


def main() -> None:
    parser = argparse.ArgumentParser(prog="agenttui", description="Terminal client for the shared agent backend")
    parser.add_argument("--host", help="Override the backend host from shared settings")
    parser.add_argument("--port", type=int, help="Override the backend port")
    parser.add_argument("--token", default=os.environ.get("CYBER_AGENT_TOKEN"), help="Backend token (or CYBER_AGENT_TOKEN)")
    args = parser.parse_args()
    try:
        connection = load_connection(host=args.host, port=args.port, token=args.token)
        app = build_app()
        app(connection).run()
    except (ValueError, APIUnavailable, RuntimeError) as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
