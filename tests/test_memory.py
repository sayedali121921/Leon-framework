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


if __name__ == "__main__":
    unittest.main()

