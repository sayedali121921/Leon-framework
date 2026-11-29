import unittest
from unittest.mock import patch

from framework.interface.client import APIUnavailable
from framework.interface.tui import build_app


class FakeClient:
    def __init__(self, _connection=None):
        self.closed = False

    def status(self):
        return {"active_agent": "recon", "resources": {"ram_used_gb": 2, "ram_total_gb": 8}, "running_tasks": []}

    def stream(self, _task_id=None):
        raise APIUnavailable("fixture disconnect")
        yield {}

    def close(self):
        self.closed = True


class TUITests(unittest.IsolatedAsyncioTestCase):
    async def test_app_renders_with_basic_terminal_size_and_disconnect_notice(self):
        with patch("framework.interface.tui.InterfaceClient", FakeClient):
            app = build_app()()
            async with app.run_test(size=(80, 24)) as pilot:
                await pilot.pause(0.2)
                status = app.query_one("#status").render()
                self.assertIn("Backend connected", str(status))
                self.assertIn("Safe Mode: ON", str(app.query_one("#notice").render()))
                await pilot.press("d")
                self.assertTrue(app.details)


if __name__ == "__main__":
    unittest.main()
