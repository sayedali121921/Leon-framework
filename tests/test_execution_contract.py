"""Regression coverage for task-scoped registered-tool execution."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import time

from fastapi.testclient import TestClient
from framework.adapters import ModelBackend
from framework.agents import create_role_agent
from framework.api import create_app
from framework.orchestrator import Orchestrator
from framework.orchestrator import EventLogger, TaskStore
from framework.orchestrator.task_state import TaskStateStore
from framework.tools.execution import RegisteredToolExecutor, ToolExecutionError
from framework.tools.live_dispatcher import LiveToolDispatcher
from framework.tools.registry import RegisteredTool
from framework.tools.scope import (
    TargetScope, TargetScopeError, current_task_target_scope, task_target_scope,
)


class TaskScopedExecutionTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.addCleanup(self.tempdir.cleanup)
        self.state = TaskStateStore(Path(self.tempdir.name) / "events.sqlite3")
        self.tool = RegisteredTool(
            name="fixture_probe",
            binary_path="/usr/bin/fixture_probe",
            argument_template=["{target}"],
            timeout_seconds=2,
            idempotent=True,
            risk_level="recon",
            requires_approval=False,
        )

    def executor(self, runner):
        sandbox = Mock()
        sandbox.run_tool.side_effect = runner
        executor = RegisteredToolExecutor(
            {self.tool.name: self.tool}, self.state, execution_enabled=True,
            sandbox_runner=sandbox,
            target_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
        )
        return executor, sandbox

    def test_task_scope_narrows_machine_allowlist_before_sandbox_call(self):
        executor, sandbox = self.executor(lambda **kwargs: subprocess.CompletedProcess([], 0, "ok", ""))
        dispatcher = LiveToolDispatcher(executor, {self.tool.name: self.tool})
        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.8/30"])):
            result = dispatcher.invoke(
                self.tool.name, {"target": "192.168.10.9"}, [self.tool.name], task_id="scope-task",
            )

        self.assertEqual(result["returncode"], 0)
        self.assertEqual(sandbox.run_tool.call_args.kwargs["allowed_cidrs"], ["192.168.10.8/30"])

    def test_task_target_outside_narrow_scope_is_rejected_before_execution(self):
        executor, sandbox = self.executor(lambda **kwargs: subprocess.CompletedProcess([], 0, "ok", ""))
        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.8/30"])):
            with self.assertRaisesRegex(ToolExecutionError, "outside the configured CIDR"):
                executor.execute("scope-reject", self.tool.name, ["192.168.10.20"])
        sandbox.run_tool.assert_not_called()

    def test_nonzero_exit_is_an_execution_failure_not_model_evidence(self):
        executor, _sandbox = self.executor(
            lambda **kwargs: subprocess.CompletedProcess([], 2, "partial", "command failed"),
        )
        dispatcher = LiveToolDispatcher(executor, {self.tool.name: self.tool})
        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.0/24"])):
            with self.assertRaisesRegex(ToolExecutionError, "nonzero exit"):
                dispatcher.invoke(
                    self.tool.name, {"target": "192.168.10.9"}, [self.tool.name], task_id="exit-task",
                )
        events = self.state.list_recent_task_state_events("exit-task")
        failure = next(event for event in events if event["kind"] == "tool_execution_failed")
        self.assertEqual(failure["detail"]["returncode"], 2)

    def test_timeout_is_an_execution_failure(self):
        executor, _sandbox = self.executor(
            lambda **kwargs: subprocess.CompletedProcess([], None, "partial", "",),
        )
        # Simulate the normalized timeout result the sandbox adapter returns.
        dispatcher = LiveToolDispatcher(executor, {self.tool.name: self.tool})
        with patch.object(executor, "execute", return_value={
            "tool": self.tool.name, "returncode": None, "stdout": "partial",
            "stderr": "", "timed_out": True,
        }):
            with self.assertRaisesRegex(ToolExecutionError, "timeout"):
                dispatcher.invoke(
                    self.tool.name, {"target": "192.168.10.9"}, [self.tool.name], task_id="timeout-task",
                )
        events = self.state.list_recent_task_state_events("timeout-task")
        failure = next(event for event in events if event["kind"] == "tool_execution_failed")
        self.assertEqual(failure["detail"]["reason"], "timeout")

    def test_parser_failure_has_its_own_audit_outcome(self):
        parsed_tool = self.tool.model_copy(update={"output_parser": "parse_nmap_xml"})
        executor = RegisteredToolExecutor(
            {parsed_tool.name: parsed_tool}, self.state, execution_enabled=True,
            runner=lambda *_args, **_kwargs: subprocess.CompletedProcess([], 0, "not XML", ""),
            target_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
        )
        dispatcher = LiveToolDispatcher(executor, {parsed_tool.name: parsed_tool})
        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.0/24"])):
            with self.assertRaisesRegex(ToolExecutionError, "output parser"):
                dispatcher.invoke(
                    parsed_tool.name, {"target": "192.168.10.9"},
                    [parsed_tool.name], task_id="parse-task",
                )
        events = self.state.list_recent_task_state_events("parse-task")
        self.assertTrue(any(event["kind"] == "tool_parsing_failed" for event in events))

    def test_parallel_agents_inherit_the_task_scope(self):
        class ScopeReader:
            allowed_tools = ()

            def __init__(self, name):
                self.name = name

            def run(self, _task, **_kwargs):
                return {"agent": self.name, "response": ",".join(
                    current_task_target_scope(TargetScope()).allowed_cidrs
                ), "status": "ok"}

        orchestrator = Orchestrator()
        orchestrator.register_agent(ScopeReader("one"))
        orchestrator.register_agent(ScopeReader("two"))
        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.8/30"])):
            results = orchestrator.dispatch_parallel("fixture", ["one", "two"])
        self.assertEqual([result["response"] for result in results], [
            "192.168.10.8/30", "192.168.10.8/30",
        ])

    def test_fallback_capabilities_do_not_expand_and_execution_failure_needs_review(self):
        class RecordingAgent:
            def __init__(self, name, allowed_tools, result):
                self.name = name
                self.allowed_tools = allowed_tools
                self.result = result
                self.received_tools = None

            def run(self, _task, *, allowed_tools=None, **_kwargs):
                self.received_tools = allowed_tools
                return {"agent": self.name, **self.result}

        failed = RecordingAgent("recon", ("fixture_probe", "second_tool"), {
            "response": "", "status": "error", "failure_class": "tool_execution_failed",
        })
        fallback = RecordingAgent("general", ("fixture_probe", "second_tool", "third_tool"), {
            "response": "independent summary", "status": "ok",
        })
        orchestrator = Orchestrator(fallback_chains={"recon": ["general"]})
        orchestrator.register_agent(failed)
        orchestrator.register_agent(fallback)
        result = orchestrator.dispatch_task("fixture", "recon", allowed_tools=["fixture_probe"])

        self.assertEqual(failed.received_tools, ["fixture_probe"])
        self.assertEqual(fallback.received_tools, ["fixture_probe"])
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["review_required"])
        self.assertEqual(result["failure_class"], "tool_execution_failed")

    def test_task_target_must_be_inside_operator_scope(self):
        operator = TargetScope(allowed_cidrs=["192.168.10.0/24"])
        self.assertEqual(operator.for_task_target("192.168.10.8/30").allowed_cidrs, ["192.168.10.8/30"])
        self.assertEqual(operator.for_task_target("local evidence").allowed_cidrs, [])
        with self.assertRaises(TargetScopeError):
            operator.for_task_target("192.168.11.0/24")

    def test_authenticated_api_passes_only_task_scope_to_mocked_wsl_tool(self):
        class SequentialModel(ModelBackend):
            def __init__(self):
                self.calls = 0

            def generate(self, prompt, system="", tools=None, keep_alive="5m"):
                self.calls += 1
                if self.calls == 1:
                    return {"content": "", "tool_calls": [{"function": {
                        "name": "fixture_probe", "arguments": {"target": "192.168.10.9"},
                    }}]}
                return {"content": "Fixture evidence reviewed."}

        logger = EventLogger(Path(self.tempdir.name) / "api-events.db")
        state_store = TaskStore(Path(self.tempdir.name) / "api-tasks.db")
        orchestrator = Orchestrator(logger=logger)
        orchestrator.register_agent(create_role_agent("recon", SequentialModel(), logger=logger))
        sandbox = Mock()
        sandbox.run_tool.return_value = subprocess.CompletedProcess([], 0, "fixture output", "")
        with patch.dict("os.environ", {"CYBER_AGENT_ENABLE_LIVE_TOOLS": "1"}), \
                patch("framework.tools.WSLSandboxRunner", return_value=sandbox), \
                patch("framework.tools.load_tool_registry", return_value={self.tool.name: self.tool}):
            app = create_app(
                orchestrator, state_store, expected_token="fixture",
                verification_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
            )
            with TestClient(app) as client:
                response = client.post("/task", headers={"X-Token": "fixture"}, json={
                    "task": "Review the authorized fixture target", "target": "192.168.10.8/30",
                    "agent": "recon", "safe_mode": False,
                })
                self.assertEqual(response.status_code, 202)
                task_id = response.json()["task_id"]
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    record = client.get(f"/task/{task_id}", headers={"X-Token": "fixture"}).json()
                    if record["status"] in {"completed", "error"}:
                        break
                    time.sleep(0.01)
                self.assertEqual(record["status"], "completed", record)
                outside = client.post("/task", headers={"X-Token": "fixture"}, json={
                    "task": "Review an out-of-scope fixture", "target": "192.168.11.0/24",
                    "agent": "recon", "safe_mode": False,
                })
                self.assertEqual(outside.status_code, 403)

        sandbox.run_tool.assert_called_once()
        self.assertEqual(sandbox.run_tool.call_args.kwargs["allowed_cidrs"], ["192.168.10.8/30"])
        task_events = orchestrator.state.list_recent_task_state_events(task_id)
        self.assertTrue(any(event["kind"] == "tool_execution" for event in task_events))
        self.assertFalse(any(event["kind"] == "tool_execution_failed" for event in task_events))


if __name__ == "__main__":
    unittest.main()
