import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner
from fastapi.testclient import TestClient

from framework.adapters import StaticBackend
from framework.api import create_app
from framework.orchestrator import EventLogger, Orchestrator, TaskStore
from framework.agents import create_role_agent
from framework.interface.api_client import APIClient
from framework.interface.cli import agentctl
from framework.interface.connection import APIConnection


class ApiRecoveryTests(unittest.TestCase):
    def test_startup_resumes_persisted_queued_task(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            logger = EventLogger(root / "events.db")
            task_store = TaskStore(root / "tasks.db")
            task_store.create("queued-task", {
                "task": "recover this task", "target": "local fixture", "preset": None, "safe_mode": True,
                "agent": "general", "pipeline": None,
                "agents": None, "tools": None,
            })
            orchestrator = Orchestrator(logger=logger, router_model=StaticBackend('{"ready":true}'))
            orchestrator.register_agent(create_role_agent("general", StaticBackend("resumed")))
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


class ApiInterfaceTests(unittest.TestCase):
    def make_stub_app(self, root: Path, runner):
        logger = EventLogger(root / "events.db")
        store = TaskStore(root / "tasks.db")
        orchestrator = Orchestrator(logger=logger)
        app = create_app(orchestrator, store, expected_token="test-token", task_runner=runner)
        return app, store

    def test_task_requires_description_and_rejects_unrestricted_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            app, _ = self.make_stub_app(Path(directory), lambda *_: {"status": "ok"})
            with TestClient(app) as client:
                headers = {"X-Token": "test-token"}
                self.assertEqual(client.post("/task", headers=headers, json={"task": "check", "target": "*"}).status_code, 422)
                self.assertEqual(client.post("/task", headers=headers, json={"task": "  ", "target": "lab.local"}).status_code, 422)
                self.assertEqual(client.post("/task", headers=headers, json={"task": "check", "target": "   "}).status_code, 422)

    def test_operator_interface_assets_are_served_by_the_backend(self):
        with tempfile.TemporaryDirectory() as directory:
            app, _ = self.make_stub_app(Path(directory), lambda *_: {"status": "ok"})
            with TestClient(app) as client:
                page = client.get("/")
                script = client.get("/assets/app.js")
                missing = client.get("/assets/unknown.js")
            self.assertEqual(page.status_code, 200)
            self.assertIn("FIRST RUN", page.text)
            self.assertEqual(script.status_code, 200)
            self.assertIn("setupCheckUpdate", script.text)
            self.assertIn("check.status === 'checking'", script.text)
            self.assertIn("list.querySelectorAll('p')", script.text)
            self.assertEqual(missing.status_code, 404)

    def test_task_status_history_and_websocket_use_one_persisted_record(self):
        with tempfile.TemporaryDirectory() as directory:
            received = []

            def runner(request, task_id, _checkpoint):
                received.append(request)
                return {"status": "ok", "response": "stub result"}

            app, _ = self.make_stub_app(Path(directory), runner)
            with TestClient(app) as client:
                response = client.post("/task", headers={"X-Token": "test-token"}, json={
                    "task": "Review the web service", "target": "app.lab.local", "preset": "web",
                })
                self.assertEqual(response.status_code, 202)
                task_id = response.json()["task_id"]
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and client.get(f"/task/{task_id}", headers={"X-Token": "test-token"}).json()["status"] not in {"completed", "error"}:
                    time.sleep(0.01)
                status = client.get("/status", headers={"X-Token": "test-token"}).json()
                history = client.get("/history", headers={"X-Token": "test-token"}).json()
                logs = client.get(f"/history/{task_id}/logs", headers={"X-Token": "test-token"}).json()
                with client.websocket_connect(f"/stream?token=test-token&task_id={task_id}") as socket:
                    event = socket.receive_json()

            self.assertEqual(received[0]["target"], "app.lab.local")
            self.assertEqual(status["running_tasks"], [])
            self.assertEqual(history[0]["task_id"], task_id)
            self.assertEqual(history[0]["result"], "stub result")
            self.assertTrue(logs["events"])
            self.assertIsInstance(event["message"], str)
            self.assertIn("raw", event)

    def test_checkpoint_holds_runner_until_approval_and_blocks_unsafe_auto_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            progressed = threading.Event()

            def runner(_request, task_id, checkpoint):
                checkpoint(task_id, "Confirm the requested state change", "high", False)
                progressed.set()
                return {"status": "ok", "response": "continued"}

            app, _ = self.make_stub_app(Path(directory), runner)
            with TestClient(app) as client:
                headers = {"X-Token": "test-token"}
                created = client.post("/task", headers=headers, json={"task": "Review", "target": "lab.local"}).json()
                task_id = created["task_id"]
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and client.get(f"/task/{task_id}/status", headers=headers).json()["status"] != "pending_approval":
                    time.sleep(0.01)
                self.assertFalse(progressed.is_set())
                self.assertEqual(client.post(f"/approve/{task_id}?auto_safe=true", headers=headers).status_code, 403)
                self.assertEqual(client.post(f"/approve/{task_id}", headers=headers).status_code, 200)
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and not progressed.is_set():
                    time.sleep(0.01)
                self.assertTrue(progressed.is_set())

    def test_shared_client_can_submit_and_another_client_can_approve_checkpoint(self):
        with tempfile.TemporaryDirectory() as directory:
            progressed = threading.Event()

            def runner(_request, task_id, checkpoint):
                checkpoint(task_id, "Review this checkpoint", "high", False)
                progressed.set()
                return {"status": "ok", "response": "continued"}

            app, _ = self.make_stub_app(Path(directory), runner)

            class TestInterfaceClient(APIClient):
                def __init__(self, transport):
                    self.connection = APIConnection("http://testserver", "test-token")
                    self._http = transport
                    self._http.headers.update({"X-Token": self.connection.token})

                def close(self):
                    pass

            with TestClient(app) as transport:
                submitter = TestInterfaceClient(transport)
                approver = TestInterfaceClient(transport)
                created = submitter.submit_task("Review", "lab.local")
                task_id = created["task_id"]

                deadline = time.monotonic() + 2
                pending = None
                while time.monotonic() < deadline:
                    status = approver.get_backend_status()
                    pending = next((task for task in status["running_tasks"] if task["task_id"] == task_id), None)
                    if pending and pending["status"] == "pending_approval":
                        break
                    time.sleep(0.01)

                self.assertIsNotNone(pending)
                self.assertEqual(pending["approval"]["risk"], "high")
                self.assertFalse(progressed.is_set())
                with patch("framework.interface.cli._create_interface_client", return_value=approver):
                    approval = CliRunner().invoke(agentctl, ["approve", task_id])
                self.assertEqual(approval.exit_code, 0, approval.output)
                self.assertIn(f"Task approved: {task_id}", approval.output)

                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and not progressed.is_set():
                    time.sleep(0.01)

                self.assertTrue(progressed.is_set())
                self.assertEqual(submitter.get_task_record(task_id)["result"]["response"], "continued")

    def test_rejecting_checkpoint_stops_runner(self):
        with tempfile.TemporaryDirectory() as directory:
            progressed = threading.Event()

            def runner(_request, task_id, checkpoint):
                checkpoint(task_id, "Confirm", "medium", False)
                progressed.set()
                return {"status": "ok", "response": "should not happen"}

            app, _ = self.make_stub_app(Path(directory), runner)
            with TestClient(app) as client:
                headers = {"X-Token": "test-token"}
                task_id = client.post("/task", headers=headers, json={"task": "Review", "target": "lab.local"}).json()["task_id"]
                deadline = time.monotonic() + 2
                while time.monotonic() < deadline and client.get(f"/task/{task_id}/status", headers=headers).json()["status"] != "pending_approval":
                    time.sleep(0.01)
                self.assertEqual(client.post(f"/reject/{task_id}", headers=headers).status_code, 200)
                deadline = time.monotonic() + 2
                status = ""
                while time.monotonic() < deadline:
                    status = client.get(f"/task/{task_id}/status", headers=headers).json()["status"]
                    if status == "rejected":
                        break
                    time.sleep(0.01)
                self.assertEqual(status, "rejected")
                self.assertFalse(progressed.is_set())


if __name__ == "__main__":
    unittest.main()
