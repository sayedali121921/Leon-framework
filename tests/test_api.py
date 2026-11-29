import tempfile
import time
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from framework.adapters import StaticBackend
from framework.api import create_app
from framework.orchestrator import EventLogger, Orchestrator, TaskStore
from framework.agents import make_role_agent


class ApiRecoveryTests(unittest.TestCase):
    def test_startup_resumes_persisted_queued_task(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logger = EventLogger(root / "events.db")
            task_store = TaskStore(root / "tasks.db")
            task_store.create("queued-task", {
                "task": "recover this task", "agent": "general", "pipeline": None,
                "agents": None, "tools": None,
            })
            orchestrator = Orchestrator(logger=logger, router_model=StaticBackend('{"ready":true}'))
            orchestrator.register(make_role_agent("general", StaticBackend("resumed")))
            app = create_app(orchestrator, task_store, expected_token="test-token")

            with TestClient(app) as client:
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    response = client.get("/task/queued-task", headers={"X-Token": "test-token"})
                    if response.json()["status"] == "completed":
                        break
                    time.sleep(0.01)

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()["result"]["response"], "resumed")


if __name__ == "__main__":
    unittest.main()
