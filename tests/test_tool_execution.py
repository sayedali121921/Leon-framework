import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from framework.orchestrator.task_state import TaskStateStore
from framework.tools.execution import RegisteredToolExecutor, ToolExecutionError
from framework.tools.registry import RegisteredTool
from framework.tools.scope import TargetScope


class RegisteredToolExecutorTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        root = Path(self.tempdir.name)
        self.state = TaskStateStore(root / "task-state.sqlite3")
        self.tool = RegisteredTool(
            name="safe_test",
            binary_path=sys.executable,
            argument_template=["-c", "print('local-safe-output')"],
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

        result = executor.execute("task-2", "safe_test", self.tool.argument_template)

        self.assertEqual(result["returncode"], 0)
        self.assertEqual(result["stdout"].strip(), "local-safe-output")
        self.assertEqual(result["stderr"], "")
        self.assertFalse(result["timed_out"])
        event = self.state.list_recent_task_state_events("task-2")[0]
        self.assertEqual(event["kind"], "tool_execution")
        self.assertEqual(event["detail"]["stdout"].strip(), "local-safe-output")

    def test_enforces_registry_timeout_and_records_timeout(self):
        short_timeout_tool = self.tool.model_copy(update={
            "timeout_seconds": 1,
            "argument_template": ["-c", "import time; time.sleep(5)"],
        })
        executor = RegisteredToolExecutor(
            {"safe_test": short_timeout_tool}, self.state, execution_enabled=True,
        )

        result = executor.execute("task-3", "safe_test", short_timeout_tool.argument_template)

        self.assertTrue(result["timed_out"])
        self.assertIsNone(result["returncode"])
        self.assertGreaterEqual(result["elapsed_seconds"], 1)
        event = self.state.list_recent_task_state_events("task-3")[0]
        self.assertTrue(event["detail"]["timed_out"])

    def test_unregistered_tool_is_rejected_and_logged_before_execution(self):
        runner = Mock()
        executor = RegisteredToolExecutor(
            {"safe_test": self.tool}, self.state, execution_enabled=True, runner=runner,
        )

        with self.assertRaisesRegex(ToolExecutionError, "not registered"):
            executor.execute("task-4", "nc", ["-c", "command"])

        runner.assert_not_called()
        event = self.state.list_recent_task_state_events("task-4")[0]
        self.assertEqual(event["kind"], "tool_execution_rejected")
        self.assertEqual(event["detail"]["reason"], "tool_not_registered")

    def test_injection_style_target_is_rejected_by_argument_validation(self):
        runner = Mock()
        nmap = RegisteredTool(
            name="nmap",
            binary_path=sys.executable,
            argument_template=["-oX", "-", "{target}"],
            timeout_seconds=3,
            idempotent=True,
            risk_level="recon",
            requires_approval=False,
        )
        executor = RegisteredToolExecutor(
            {"nmap": nmap}, self.state, execution_enabled=True, runner=runner,
            target_scope=TargetScope(allowed_cidrs=["127.0.0.0/8"]),
        )

        with self.assertRaisesRegex(ToolExecutionError, "were rejected"):
            executor.execute("task-5", "nmap", ["-oX", "-", "127.0.0.1; rm -rf /"])

        runner.assert_not_called()
        event = self.state.list_recent_task_state_events("task-5")[0]
        self.assertEqual(event["kind"], "tool_execution_rejected")
        self.assertEqual(event["detail"]["reason"], "argument_validation_failed")

    def test_in_range_target_is_allowed_by_configured_cidr(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "ok", ""))
        nmap = RegisteredTool(
            name="nmap",
            binary_path=sys.executable,
            argument_template=["-oX", "-", "{target}"],
            timeout_seconds=3,
            idempotent=True,
            risk_level="recon",
            requires_approval=False,
        )
        executor = RegisteredToolExecutor(
            {"nmap": nmap}, self.state, execution_enabled=True, runner=runner,
            target_scope=TargetScope(allowed_cidrs=["192.168.56.0/24"]),
        )

        result = executor.execute("task-8", "nmap", ["-oX", "-", "192.168.56.10"])

        self.assertEqual(result["returncode"], 0)
        runner.assert_called_once()

    def test_out_of_range_target_is_rejected_before_execution(self):
        runner = Mock()
        nmap = RegisteredTool(
            name="nmap",
            binary_path=sys.executable,
            argument_template=["-oX", "-", "{target}"],
            timeout_seconds=3,
            idempotent=True,
            risk_level="recon",
            requires_approval=False,
        )
        executor = RegisteredToolExecutor(
            {"nmap": nmap}, self.state, execution_enabled=True, runner=runner,
            target_scope=TargetScope(allowed_cidrs=["192.168.56.0/24"]),
        )

        with self.assertRaisesRegex(ToolExecutionError, "outside the configured CIDR"):
            executor.execute("task-9", "nmap", ["-oX", "-", "10.0.0.1"])

        runner.assert_not_called()
        event = self.state.list_recent_task_state_events("task-9")[0]
        self.assertEqual(event["detail"]["reason"], "target_out_of_scope")

    def test_malformed_target_is_rejected_by_scope_validation(self):
        runner = Mock()
        nmap = RegisteredTool(
            name="nmap",
            binary_path=sys.executable,
            argument_template=["-oX", "-", "{target}"],
            timeout_seconds=3,
            idempotent=True,
            risk_level="recon",
            requires_approval=False,
        )
        executor = RegisteredToolExecutor(
            {"nmap": nmap}, self.state, execution_enabled=True, runner=runner,
            target_scope=TargetScope(allowed_cidrs=["192.168.56.0/24"]),
        )

        with self.assertRaisesRegex(ToolExecutionError, "valid IP address or CIDR"):
            executor.execute("task-10", "nmap", ["-oX", "-", "wintermute.lab"])

        runner.assert_not_called()
        event = self.state.list_recent_task_state_events("task-10")[0]
        self.assertEqual(event["detail"]["reason"], "target_out_of_scope")

    def test_valid_argument_vector_matches_the_registered_template(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "<nmaprun/>", ""))
        nmap = RegisteredTool(
            name="nmap",
            binary_path=sys.executable,
            argument_template=["-oX", "-", "{target}"],
            timeout_seconds=3,
            idempotent=True,
            risk_level="recon",
            requires_approval=False,
        )
        executor = RegisteredToolExecutor(
            {"nmap": nmap}, self.state, execution_enabled=True, runner=runner,
            target_scope=TargetScope(allowed_cidrs=["127.0.0.0/8"]),
        )

        result = executor.execute("task-7", "nmap", ["-oX", "-", "127.0.0.1"])

        self.assertEqual(result["returncode"], 0)
        runner.assert_called_once()
        self.assertEqual(runner.call_args.args[0], [sys.executable, "-oX", "-", "127.0.0.1"])
        self.assertFalse(runner.call_args.kwargs["shell"])

    def test_registered_literal_flags_cannot_be_changed_or_extended(self):
        runner = Mock()
        nmap = RegisteredTool(
            name="nmap",
            binary_path=sys.executable,
            argument_template=["-oX", "-", "{target}"],
            timeout_seconds=3,
            idempotent=True,
            risk_level="recon",
            requires_approval=False,
        )
        executor = RegisteredToolExecutor(
            {"nmap": nmap}, self.state, execution_enabled=True, runner=runner,
        )

        with self.assertRaisesRegex(ToolExecutionError, "were rejected"):
            executor.execute("task-6", "nmap", ["-oN", "-", "127.0.0.1"])

        runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
