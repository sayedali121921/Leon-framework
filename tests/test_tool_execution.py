import sys
import tempfile
import unittest
from pathlib import Path

from framework.orchestrator.task_state import TaskStateStore
from framework.tools.execution import RegisteredToolExecutor, ToolExecutionError
from framework.tools.registry import RegisteredTool


class RegisteredToolExecutorTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        root = Path(self.tempdir.name)
        self.state = TaskStateStore(root / "task-state.sqlite3")
        self.tool = RegisteredTool(
            name="safe_test",
            binary_path=sys.executable,
            argument_template=["{test_args}"],
            timeout_seconds=3,
            idempotent=True,
            risk_level="recon",
            requires_approval=False,
        )

    def test_execution_is_disabled_until_safety_controls_are_wired(self):
        executor = RegisteredToolExecutor({"safe_test": self.tool}, self.state)

        with self.assertRaisesRegex(ToolExecutionError, "disabled"):
            executor.execute("task-1", "safe_test", ["-c", "print('hello')"])

        events = self.state.list_recent_task_state_events("task-1")
        self.assertEqual(events[0]["kind"], "tool_execution_rejected")
        self.assertEqual(events[0]["detail"]["reason"], "execution_disabled")

    def test_captures_real_local_process_output_and_logs_execution(self):
        executor = RegisteredToolExecutor({"safe_test": self.tool}, self.state, execution_enabled=True)

        result = executor.execute("task-2", "safe_test", ["-c", "print('local-safe-output')"])

        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["stdout"].strip(), "local-safe-output")
        self.assertEqual(result["stderr"], "")
        self.assertFalse(result["timed_out"])
        event = self.state.list_recent_task_state_events("task-2")[0]
        self.assertEqual(event["kind"], "tool_execution")
        self.assertEqual(event["detail"]["stdout"].strip(), "local-safe-output")

    def test_enforces_registry_timeout_and_records_timeout(self):
        short_timeout_tool = self.tool.model_copy(update={"timeout_seconds": 1})
        executor = RegisteredToolExecutor(
            {"safe_test": short_timeout_tool}, self.state, execution_enabled=True,
        )

        result = executor.execute("task-3", "safe_test", ["-c", "import time; time.sleep(5)"])

        self.assertTrue(result["timed_out"])
        self.assertIsNone(result["returncode"])
        self.assertGreaterEqual(result["elapsed_seconds"], 1)
        event = self.state.list_recent_task_state_events("task-3")[0]
        self.assertTrue(event["detail"]["timed_out"])


if __name__ == "__main__":
    unittest.main()
