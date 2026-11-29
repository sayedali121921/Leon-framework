import tempfile
import unittest
import sqlite3
from contextlib import closing
from pathlib import Path

from framework.orchestrator import TaskStateStore, TaskStore


class TaskStoreTests(unittest.TestCase):
    def test_persists_status_and_result(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStore(Path(directory) / "tasks.db")
            store.create("task-1")
            store.update("task-1", "completed", {"status": "ok"})
            record = store.get("task-1")
        self.assertEqual(record["status"], "completed")
        self.assertEqual(record["result"]["status"], "ok")

    def test_rejects_unknown_task_status(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStore(Path(directory) / "tasks.db")
            store.create("task-1")
            with self.assertRaises(ValueError):
                store.update("task-1", "unknown")

    def test_persists_request_for_restart_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStore(Path(directory) / "tasks.db")
            request = {"task": "review logs", "agent": "log_analyst", "tools": []}
            store.create("task-1", request)
            store.update("task-1", "running")
            recovered = TaskStore(Path(directory) / "tasks.db").recoverable()
        self.assertEqual(recovered, [{"task_id": "task-1", "status": "running", "request": request}])

    def test_task_state_is_append_only_persistent_and_summarized(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.db"
            store = TaskStateStore(path)
            store.append("task-1", "tool_result", {"tool": "parse_log", "result": {"lines": 3}})
            reopened = TaskStateStore(path)
            events = reopened.recent("task-1")
            summary = reopened.summary("task-1")
            self.assertEqual(events[0]["kind"], "tool_result")
            self.assertIn('\\"lines\\": 3', summary)
            with self.assertRaises(sqlite3.IntegrityError):
                with closing(sqlite3.connect(path)) as connection, connection:
                    connection.execute("DELETE FROM task_state")

    def test_compacts_long_state_into_attempt_result_categories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = TaskStateStore(Path(directory) / "events.db")
            for index in range(6):
                store.append("task-compact", "agent_started", {"agent": f"agent-{index}"})
            for index in range(6):
                store.append("task-compact", "tool_result", {"verified": index})
            events = store.recent("task-compact", limit=30)
            compacted = next(event for event in events if event["kind"] == "compaction")
            summary = store.summary("task-compact")
        self.assertEqual(len(compacted["detail"]["attempted"]), 6)
        self.assertEqual(len(compacted["detail"]["confirmed"]), 6)
        self.assertIn("compaction", summary)
        self.assertEqual(len(events), 13)


if __name__ == "__main__":
    unittest.main()
