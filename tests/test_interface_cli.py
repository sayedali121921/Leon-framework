import unittest
from unittest.mock import patch

from click.testing import CliRunner

from framework.interface.cli import agentctl
from framework.interface.connection import load_connection


class InterfaceCliTests(unittest.TestCase):
    def test_rejects_remote_backend_urls(self):
        with patch.dict("os.environ", {"CYBER_AGENT_API_URL": "http://api.example.com"}):
            with self.assertRaisesRegex(ValueError, "must run on this computer"):
                load_connection()

    def test_accepts_local_backend_urls(self):
        with patch.dict("os.environ", {"CYBER_AGENT_API_URL": "http://127.0.0.1:8000"}):
            self.assertEqual(load_connection().base_url, "http://127.0.0.1:8000")

    def test_run_requires_safe_nonempty_target_before_connecting(self):
        runner = CliRunner()
        missing = runner.invoke(agentctl, ["run", "--task", "inspect", "--target", "*"])
        empty = runner.invoke(agentctl, ["run", "--task", "inspect", "--target", " "])
        self.assertNotEqual(missing.exit_code, 0)
        self.assertNotEqual(empty.exit_code, 0)
        self.assertIn("unrestricted", missing.output)
        self.assertIn("target or scope is required", empty.output)

    def test_task_description_is_required_and_never_sent_blank(self):
        result = CliRunner().invoke(agentctl, ["run", "--task", " ", "--target", "lab.local"])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("task description cannot be empty", result.output)

    def test_status_warns_when_degraded_embeddings_are_active(self):
        class FakeClient:
            def status(self):
                return {"degraded_embeddings": True, "active_agent": "idle"}

            def close(self):
                pass

        with patch("framework.interface.cli._with_client", return_value=FakeClient()):
            result = CliRunner().invoke(agentctl, ["status"])

        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("WARNING: reduced hash embeddings are active", result.output)


if __name__ == "__main__":
    unittest.main()
