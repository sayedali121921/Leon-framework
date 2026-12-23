import subprocess
import sys
import threading
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

from framework.api.approval import ApprovalGate, TaskRejected
from framework.orchestrator.task_state import TaskStateStore, TaskStore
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
        executor = RegisteredToolExecutor(
            {"safe_test": self.tool}, self.state, execution_enabled=True, runner=subprocess.run,
        )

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
            runner=subprocess.run,
        )

        result = executor.execute("task-3", "safe_test", short_timeout_tool.argument_template)

        self.assertTrue(result["timed_out"])
        self.assertIsNone(result["returncode"])
        self.assertGreaterEqual(result["elapsed_seconds"], 1)
        event = self.state.list_recent_task_state_events("task-3")[0]
        self.assertTrue(event["detail"]["timed_out"])

    def test_enabled_execution_without_sandbox_or_injected_test_runner_is_blocked(self):
        executor = RegisteredToolExecutor(
            {"safe_test": self.tool}, self.state, execution_enabled=True,
        )

        with self.assertRaisesRegex(ToolExecutionError, "requires a configured sandbox runner"):
            executor.execute("task-no-sandbox", "safe_test", self.tool.argument_template)

        event = self.state.list_recent_task_state_events("task-no-sandbox")[0]
        self.assertEqual(event["detail"]["reason"], "sandbox_runner_unavailable")

    def test_executor_routes_registered_tool_through_sandbox_runner(self):
        sandbox_runner = Mock()
        sandbox_runner.run_tool.return_value = subprocess.CompletedProcess(
            ["nmap"], 0, "sandbox-output", "",
        )
        nmap = RegisteredTool(
            name="nmap",
            binary_path="ignored-host-binary",
            argument_template=["-oX", "-", "{target}"],
            timeout_seconds=17,
            idempotent=True,
            risk_level="recon",
            requires_approval=False,
        ).model_copy(update={"execution_backend": "wsl", "execution_distro": "kali-test"})
        scope = TargetScope(allowed_cidrs=["192.168.56.0/24"])
        executor = RegisteredToolExecutor(
            {"nmap": nmap}, self.state, execution_enabled=True,
            sandbox_runner=sandbox_runner, target_scope=scope,
        )

        result = executor.execute("task-sandbox", "nmap", ["-oX", "-", "192.168.56.10"])

        self.assertEqual(result["stdout"], "sandbox-output")
        sandbox_runner.run_tool.assert_called_once_with(
            task_id="task-sandbox",
            tool_name="nmap",
            arguments=["-oX", "-", "192.168.56.10"],
            timeout_seconds=17,
            allowed_cidrs=["192.168.56.0/24"],
            binary_path="ignored-host-binary",
            distro="kali-test",
        )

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
            target_scope=TargetScope(allowed_cidrs=["127.0.0.1/32"]),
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
            target_scope=TargetScope(allowed_cidrs=["127.0.0.1/32"]),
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

    def test_exploitation_execution_waits_for_manual_approval(self):
        runner = Mock(return_value=subprocess.CompletedProcess([], 0, "done", ""))
        task_id = "task-approval"
        task_store = TaskStore(Path(self.tempdir.name) / "tasks.sqlite3")
        task_store.create(task_id, {"task": "lab credential check"})
        gate = ApprovalGate(task_store, lambda *_args: None, timeout_seconds=3)
        hydra = RegisteredTool(
            name="hydra",
            binary_path=sys.executable,
            argument_template=["-L", "{userlist}", "-P", "{passlist}", "{target}", "{service}"],
            timeout_seconds=3,
            idempotent=False,
            risk_level="exploitation",
            requires_approval=True,
        )
        executor = RegisteredToolExecutor(
            {"hydra": hydra}, self.state, execution_enabled=True, runner=runner,
            target_scope=TargetScope(allowed_cidrs=["192.168.56.0/24"]),
            approval_gate=gate,
        )
        result = []
        errors = []

        def execute():
            try:
                result.append(executor.execute(
                    task_id, "hydra",
                    ["-L", "users.txt", "-P", "passwords.txt", "192.168.56.12", "ssh"],
                ))
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=execute)
        worker.start()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not gate.list_pending_approvals():
            time.sleep(0.01)

        self.assertIn(task_id, gate.list_pending_approvals())
        runner.assert_not_called()
        self.assertEqual(task_store.get_task(task_id)["status"], "pending_approval")
        with self.assertRaises(PermissionError):
            gate.resolve(task_id, "approve", auto_safe=True)

        gate.resolve(task_id, "approve")
        worker.join(timeout=2)

        self.assertFalse(worker.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(result[0]["returncode"], 0)
        runner.assert_called_once()
        event_kinds = [event["kind"] for event in self.state.list_recent_task_state_events(task_id)]
        self.assertIn("tool_approval_requested", event_kinds)
        self.assertIn("tool_approval_granted", event_kinds)

    def test_parallel_approval_checkpoints_for_one_task_are_serialized(self):
        task_id = "parallel-approval"
        task_store = TaskStore(Path(self.tempdir.name) / "parallel-tasks.sqlite3")
        task_store.create(task_id, {"task": "parallel review"})
        published = []
        publish_lock = threading.Lock()
        both_ready = threading.Barrier(2)

        def publish(_task_id, event, _detail):
            if event == "approval_required":
                with publish_lock:
                    published.append(event)

        gate = ApprovalGate(task_store, publish, timeout_seconds=3)
        errors = []

        def checkpoint(description):
            try:
                both_ready.wait(timeout=1)
                gate.checkpoint(task_id, description, "high", False)
            except Exception as exc:
                errors.append(exc)

        workers = [threading.Thread(target=checkpoint, args=(f"step {index}",)) for index in range(2)]
        for worker in workers:
            worker.start()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not gate.list_pending_approvals():
            time.sleep(0.01)

        self.assertEqual(len(gate.list_pending_approvals()), 1)
        gate.resolve(task_id, "approve")
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            with publish_lock:
                if len(published) == 2:
                    break
            time.sleep(0.01)
        self.assertEqual(len(gate.list_pending_approvals()), 1)
        gate.resolve(task_id, "approve")
        for worker in workers:
            worker.join(timeout=2)

        self.assertEqual(errors, [])
        self.assertTrue(all(not worker.is_alive() for worker in workers))
        with publish_lock:
            self.assertEqual(len(published), 2)

    def test_rejected_exploitation_approval_never_reaches_runner(self):
        runner = Mock()
        task_id = "task-rejected"
        task_store = TaskStore(Path(self.tempdir.name) / "rejected-tasks.sqlite3")
        task_store.create(task_id, {"task": "lab credential check"})
        gate = ApprovalGate(task_store, lambda *_args: None, timeout_seconds=3)
        hydra = RegisteredTool(
            name="hydra",
            binary_path=sys.executable,
            argument_template=["-L", "{userlist}", "-P", "{passlist}", "{target}", "{service}"],
            timeout_seconds=3,
            idempotent=False,
            risk_level="exploitation",
            requires_approval=True,
        )
        executor = RegisteredToolExecutor(
            {"hydra": hydra}, self.state, execution_enabled=True, runner=runner,
            target_scope=TargetScope(allowed_cidrs=["192.168.56.0/24"]),
            approval_gate=gate,
        )
        errors = []

        def execute():
            try:
                executor.execute(
                    task_id, "hydra",
                    ["-L", "users.txt", "-P", "passwords.txt", "192.168.56.12", "ssh"],
                )
            except Exception as exc:
                errors.append(exc)

        worker = threading.Thread(target=execute)
        worker.start()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and not gate.list_pending_approvals():
            time.sleep(0.01)

        self.assertIn(task_id, gate.list_pending_approvals())
        gate.resolve(task_id, "reject")
        worker.join(timeout=2)

        self.assertFalse(worker.is_alive())
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], TaskRejected)
        runner.assert_not_called()
        event_kinds = [event["kind"] for event in self.state.list_recent_task_state_events(task_id)]
        self.assertIn("tool_approval_rejected", event_kinds)
        self.assertNotIn("tool_execution", event_kinds)

    def test_approval_required_tool_is_blocked_when_gate_is_missing(self):
        runner = Mock()
        hydra = RegisteredTool(
            name="hydra",
            binary_path=sys.executable,
            argument_template=["-L", "{userlist}", "-P", "{passlist}", "{target}", "{service}"],
            timeout_seconds=3,
            idempotent=False,
            risk_level="exploitation",
            requires_approval=True,
        )
        executor = RegisteredToolExecutor(
            {"hydra": hydra}, self.state, execution_enabled=True, runner=runner,
            target_scope=TargetScope(allowed_cidrs=["192.168.56.0/24"]),
        )

        with self.assertRaisesRegex(ToolExecutionError, "no ApprovalGate"):
            executor.execute(
                "task-no-gate", "hydra",
                ["-L", "users.txt", "-P", "passwords.txt", "192.168.56.12", "ssh"],
            )

        runner.assert_not_called()
        event = self.state.list_recent_task_state_events("task-no-gate")[0]
        self.assertEqual(event["detail"]["reason"], "approval_gate_unavailable")


if __name__ == "__main__":
    unittest.main()
