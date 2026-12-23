import tempfile
import unittest
import sqlite3
import subprocess
import sys
import json
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from framework.adapters.model_adapter import ModelBackendError
from framework.orchestrator import TaskStateStore, TaskStore
from framework.orchestrator.verifier import DeterministicVerifier
import framework.orchestrator.task_state as task_state_module


class TaskStoreTests(unittest.TestCase):
    def test_task_history_reads_rows_in_one_select(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStore(Path(directory) / "tasks.db")
            for task_id in ("first", "second", "third"):
                store.create(task_id, {"target": "lab.local", "task": task_id})
            with closing(sqlite3.connect(store.database_path)) as connection, connection:
                connection.executemany(
                    "UPDATE tasks SET created_at = ? WHERE task_id = ?",
                    [("2026-01-01T00:00:00+00:00", "first"),
                     ("2026-01-02T00:00:00+00:00", "second"),
                     ("2026-01-03T00:00:00+00:00", "third")],
                )
            statements = []
            connect = task_state_module.sqlite3.connect

            def tracked_connect(*args, **kwargs):
                connection = connect(*args, **kwargs)
                connection.set_trace_callback(statements.append)
                return connection

            with patch("framework.orchestrator.task_state.sqlite3.connect", side_effect=tracked_connect):
                records = store.list_tasks(limit=3)

        selects = [sql for sql in statements if sql.lstrip().upper().startswith("SELECT") and "FROM tasks" in sql]
        self.assertEqual(len(selects), 1)
        self.assertEqual([record["task_id"] for record in records], ["third", "second", "first"])
        self.assertTrue(all(record["request"]["target"] == "lab.local" for record in records))

    def test_persists_status_and_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStore(Path(directory) / "tasks.db")
            store.create("task-1")
            store.update("task-1", "completed", {"status": "ok"})
            record = store.get_task("task-1")
        self.assertEqual(record["status"], "completed")
        self.assertEqual(record["result"]["status"], "ok")

    def test_rejects_unknown_task_status(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStore(Path(directory) / "tasks.db")
            store.create("task-1")
            with self.assertRaises(ValueError):
                store.update("task-1", "unknown")

    def test_lists_queued_running_and_approval_waiting_requests_for_startup_handling(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStore(Path(directory) / "tasks.db")
            request = {"task": "review logs", "agent": "log_analyst", "tools": []}
            store.create("queued", request)
            store.create("running", request)
            store.update("running", "running")
            store.create("approval", request)
            store.update("approval", "pending_approval")
            recovered = TaskStore(Path(directory) / "tasks.db").list_recoverable_tasks()
        self.assertEqual(
            [(record["task_id"], record["status"]) for record in recovered],
            [("queued", "queued"), ("running", "running"), ("approval", "pending_approval")],
        )
        self.assertTrue(all(record["request"] == request for record in recovered))

    def test_lists_only_active_tasks_without_a_recent_history_limit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "tasks.db"
            store = TaskStore(path)
            store.create("long-running", {"target": "lab.local"})
            store.update("long-running", "running")
            with closing(sqlite3.connect(path)) as connection, connection:
                connection.execute(
                    "UPDATE tasks SET created_at = ? WHERE task_id = ?",
                    ("2025-01-01T00:00:00+00:00", "long-running"),
                )
                connection.executemany(
                    "INSERT INTO tasks(task_id, created_at, updated_at, status, request_json) "
                    "VALUES (?, ?, ?, 'completed', ?)",
                    [
                        (f"done-{index:04d}", "2026-01-01T00:00:00+00:00",
                         "2026-01-01T00:00:00+00:00", "{}")
                        for index in range(1001)
                    ],
                )
            self.assertNotIn("long-running", [item["task_id"] for item in store.list_tasks(limit=1000)])
            active = store.list_active_tasks()
        self.assertEqual([item["task_id"] for item in active], ["long-running"])
        self.assertEqual(active[0]["request"], {"target": "lab.local"})

    def test_task_state_is_append_only_persistent_and_summarized(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.db"
            store = TaskStateStore(path)
            store.append_task_state_event("task-1", "tool_result", {"tool": "parse_log", "result": {"lines": 3}})
            reopened = TaskStateStore(path)
            events = reopened.list_recent_task_state_events("task-1")
            summary = reopened.render_task_state_summary("task-1")
            self.assertEqual(events[0]["kind"], "tool_result")
            self.assertIn('\\"lines\\": 3', summary)
            with self.assertRaises(sqlite3.IntegrityError):
                with closing(sqlite3.connect(path)) as connection, connection:
                    connection.execute("DELETE FROM task_state")

    def test_event_api_persists_full_and_incremental_history_across_process_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.db"
            write_code = (
                "from framework.orchestrator.task_state import TaskStateStore; import os; "
                f"s=TaskStateStore({str(path)!r}); "
                "s.log_event('task-restart','planner','hypothesis','service may be exposed',{'port':443}); "
                "s.log_event('task-restart','agent','command_result','connection refused'); "
                "os._exit(23)"
            )
            process = subprocess.run([sys.executable, "-c", write_code], check=False)
            self.assertEqual(process.returncode, 23)

            read_code = (
                "from framework.orchestrator.task_state import TaskStateStore; import json; "
                f"s=TaskStateStore({str(path)!r}); "
                "print(json.dumps(s.get_task_state('task-restart')))"
            )
            restarted = subprocess.run([sys.executable, "-c", read_code], check=True, capture_output=True, text=True)
            import json
            history = json.loads(restarted.stdout)
            self.assertEqual([event["event_type"] for event in history], ["hypothesis", "command_result"])
            self.assertEqual(history[0]["metadata"], {"port": 443})
            self.assertEqual(history[1]["content"], "connection refused")
            self.assertEqual(TaskStateStore(path).get_task_state("task-restart", since=history[0]["sequence"]), [history[1]])

    def test_orchestrator_reads_shared_events_before_agent_and_records_result(self) -> None:
        from framework.orchestrator import EventLogger, Orchestrator

        class EchoAgent:
            name = "echo"
            role_prompt = "echo"
            def run(self, task, **kwargs):
                self.seen_task = task
                return {"agent": "echo", "response": "done", "status": "ok"}

        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            orchestrator = Orchestrator(logger=logger)
            agent = EchoAgent()
            orchestrator.register_agent(agent)
            orchestrator.state.log_event("task-1", "operator", "hypothesis", "existing durable fact")
            orchestrator.dispatch_task("review evidence", "echo", task_id="task-1")
            self.assertIn("existing durable fact", agent.seen_task)
            history = orchestrator.state.get_task_state("task-1")
        self.assertEqual(history[-1]["event_type"], "agent_result")
        self.assertEqual(history[-1]["content"], "done")

    def test_periodic_compaction_summarizes_long_log_and_bounds_agent_context(self) -> None:
        fixture_path = Path(__file__).parent / "fixtures" / "task_compaction_golden.json"
        golden = json.loads(fixture_path.read_text(encoding="utf-8"))
        compactor_inputs = []

        def fake_qwen_compactor(events):
            compactor_inputs.append(events)
            content = " ".join(event["content"] for event in events)
            expected = golden["expected"]
            self.assertTrue(all(term in content for term in golden["preserve_terms"]))
            return expected

        with tempfile.TemporaryDirectory() as directory:
            store = TaskStateStore(Path(directory) / "events.db", compactor=fake_qwen_compactor)
            for index in range(32):
                content = f"event {index}: routine evidence check"
                if index == 0:
                    content = "Queried 127.0.0.1:8080 over HTTP"
                elif index == 1:
                    content = "HTTP returned status 200"
                elif index == 2:
                    content = "Response body still needs review"
                store.log_event("compact-task", "agent", "command_result", content)
            summaries = [item for item in store.get_task_state("compact-task") if item["event_type"] == "compaction_summary"]
            context = store.get_agent_context("compact-task")
            store.log_event("compact-task", "agent", "hypothesis", "new lead after compaction")
            updated_context = store.get_agent_context("compact-task")

        self.assertEqual(len(compactor_inputs), 2)
        self.assertGreaterEqual(len(compactor_inputs[0]), 15)
        self.assertEqual(len(summaries), 2)
        latest = json.loads(context[0]["content"])
        self.assertEqual(latest["confirmed"], golden["expected"]["confirmed"])
        self.assertLess(len(context), 32)
        self.assertEqual(
            [event["event_type"] for event in updated_context],
            ["compaction_summary", "command_result", "command_result", "hypothesis"],
        )

    def test_compacts_long_state_into_attempt_result_categories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStateStore(Path(directory) / "events.db")
            for index in range(6):
                store.append_task_state_event("task-compact", "agent_started", {"agent": f"agent-{index}"})
            for index in range(6):
                store.append_task_state_event("task-compact", "tool_result", {"verified": index})
            events = store.list_recent_task_state_events("task-compact", limit=30)
            compacted = next(event for event in events if event["kind"] == "compaction")
            summary = store.render_task_state_summary("task-compact")
        self.assertEqual(len(compacted["detail"]["attempted"]), 6)
        self.assertEqual(len(compacted["detail"]["confirmed"]), 6)
        self.assertIn("compaction", summary)
        self.assertEqual(len(events), 13)

    def test_compaction_model_failure_does_not_fail_verification_event_persistence(self) -> None:
        calls = []

        def failing_compactor(events):
            calls.append(events)
            raise ModelBackendError("model returned truncated output")

        with tempfile.TemporaryDirectory() as directory:
            store = TaskStateStore(
                Path(directory) / "events.db", compactor=failing_compactor, compaction_interval=15,
            )
            for index in range(14):
                store.log_event("task-compact-failure", "agent", "command_result", f"evidence {index}")

            result = DeterministicVerifier(store).verify_claim(
                "flag_format", "task-compact-failure", "verifier", "candidate flag",
                value="flag{test}", pattern=r"flag\{[^}]+\}",
            )
            store.log_event("task-compact-failure", "agent", "hypothesis", "follow-up remains possible")
            events = store.get_task_state("task-compact-failure")

        self.assertTrue(result.passed)
        self.assertEqual(len(calls), 1)
        self.assertIn("verification_result", [event["event_type"] for event in events])
        failures = [event for event in events if event["event_type"] == "compaction_failure"]
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["metadata"]["failure_type"], "ModelBackendError")
        self.assertIn("original events remain available", failures[0]["content"])

    def test_invalid_compaction_summary_falls_back_without_failing_event_write(self) -> None:
        compactor_calls = []

        def malformed_compactor(_events):
            compactor_calls.append(True)
            return {"tried": "not a list", "confirmed": [], "open": []}

        with tempfile.TemporaryDirectory() as directory:
            store = TaskStateStore(
                Path(directory) / "events.db", compactor=malformed_compactor, compaction_interval=15,
            )
            for index in range(14):
                store.log_event("task-bad-summary", "agent", "command_result", f"evidence {index}")

            persisted = store.log_event("task-bad-summary", "verifier", "verification_result", "check passed")
            store.log_event("task-bad-summary", "agent", "follow_up", "review can continue")
            history = store.get_task_state("task-bad-summary")

        self.assertEqual(persisted["event_type"], "verification_result")
        self.assertIn("verification_result", [event["event_type"] for event in history])
        failures = [event for event in history if event["event_type"] == "compaction_failure"]
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0]["metadata"]["failure_type"], "ValueError")
        self.assertEqual(len(compactor_calls), 1)


if __name__ == "__main__":
    unittest.main()
