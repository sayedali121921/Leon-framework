import tempfile
import unittest
from pathlib import Path

from framework.orchestrator import TaskStore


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


if __name__ == "__main__":
    unittest.main()
