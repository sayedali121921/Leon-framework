import asyncio
import unittest
import threading
from unittest.mock import patch

from framework.interface.api_client import APIUnavailable
from framework.interface.tui import build_app


class FakeClient:
    def __init__(self, _connection=None):
        self.closed = False

    def get_backend_status(self):
        return {"active_agent": "recon", "resources": {"ram_used_gb": 2, "ram_total_gb": 8}, "running_tasks": []}

    def stream_task_events(self, _task_id=None):
        raise APIUnavailable("fixture disconnect")
        yield {}

    def close(self):
        self.closed = True


class TUITests(unittest.IsolatedAsyncioTestCase):
    async def test_app_renders_with_basic_terminal_size_and_disconnect_notice(self):
        with patch("framework.interface.tui.APIClient", FakeClient):
            app = build_app()()
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.pause(0.2)
                status = app.query_one("#status").render()
                self.assertIn("Backend connected", str(status))
                self.assertIn("Safe Mode: ON", str(app.query_one("#notice").render()))
                await pilot.press("d")
                self.assertTrue(app.details)

    async def test_pending_checkpoint_requires_explicit_approval(self):
        approved = threading.Event()

        class PendingClient(FakeClient):
            def get_backend_status(self):
                return {
                    "active_agent": "recon",
                    "resources": {},
                    "running_tasks": [{
                        "task_id": "task-123",
                        "status": "pending_approval",
                        "approval": {"description": "Review this step", "risk": "high", "idempotent": False},
                    }],
                }

            def approve_task(self, task_id):
                self.approved_task = task_id
                approved.set()
                return {"status": "approved"}

        with patch("framework.interface.tui.APIClient", PendingClient):
            app = build_app()()
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.pause(0.2)
                self.assertEqual(app._pending_task, "task-123")
                self.assertIn("Approval required", str(app.screen.query_one("#approval-title").render()))
                await pilot.press("y")
                deadline = asyncio.get_running_loop().time() + 1
                while asyncio.get_running_loop().time() < deadline and not approved.is_set():
                    await pilot.pause(0.02)
                self.assertTrue(approved.is_set())
                self.assertEqual(app.client.approved_task, "task-123")


if __name__ == "__main__":
    unittest.main()
