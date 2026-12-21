"""Regression coverage for task-scoped registered-tool execution."""

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
import time

from fastapi.testclient import TestClient
from framework.adapters import ModelBackend, StaticBackend
from framework.agents import create_role_agent
from framework.api import create_app
from framework.orchestrator import Orchestrator
from framework.orchestrator import EventLogger, TaskStore
from framework.orchestrator.investigation import (
    create_investigation_plan,
    finalize_investigation_report,
    validate_investigation_plan,
)
from framework.orchestrator.task_state import TaskStateStore
from framework.tools.execution import RegisteredToolExecutor, ToolExecutionError
from framework.tools.live_dispatcher import LiveToolDispatcher
from framework.tools.registry import RegisteredTool, ToolDiscoveryResult
from framework.tools.scope import (
    TargetScope, TargetScopeError, current_task_target_scope, task_target_scope,
)


def _completed_with_output_limit():
    completed = subprocess.CompletedProcess([], -9, "partial", "")
    completed.output_limited = True
    return completed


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

    def test_preflighted_wordlist_is_a_fixed_optional_argument(self):
        tool = RegisteredTool(
            name="gobuster", binary_path="/usr/bin/gobuster",
            argument_template=["dir", "-u", "{url}", "-w", "{wordlist}"],
            argument_defaults={"wordlist": "/usr/share/dirb/wordlists/common.txt"},
            required_files=["/usr/share/dirb/wordlists/common.txt"],
            timeout_seconds=5, idempotent=True, risk_level="recon", requires_approval=False,
        )
        observed = []
        executor = RegisteredToolExecutor(
            {tool.name: tool}, self.state, execution_enabled=True,
            runner=lambda argv, **_kwargs: (observed.append(argv) or subprocess.CompletedProcess(argv, 0, "ok", "")),
            target_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
        )
        dispatcher = LiveToolDispatcher(executor, {tool.name: tool})
        schema = dispatcher.model_tool_registry({tool.name: tool})[tool.name]["definition"]["function"]["parameters"]
        self.assertEqual(schema["required"], ["url"])
        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.0/24"])):
            dispatcher.invoke(tool.name, {"url": "http://192.168.10.9"}, [tool.name], task_id="wordlist-default")
        self.assertEqual(observed[0][-1], "/usr/share/dirb/wordlists/common.txt")

    def test_nikto_accepts_a_web_url_only_when_its_host_is_in_task_scope(self):
        tool = RegisteredTool(
            name="nikto", binary_path="/usr/bin/nikto",
            argument_template=["-host", "{target}"], timeout_seconds=5,
            idempotent=True, risk_level="recon", requires_approval=False,
        )
        calls = []
        executor = RegisteredToolExecutor(
            {tool.name: tool}, self.state, execution_enabled=True,
            runner=lambda argv, **_kwargs: (
                calls.append(argv) or subprocess.CompletedProcess(argv, 0, "ok", "")
            ),
            target_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
        )
        dispatcher = LiveToolDispatcher(executor, {tool.name: tool})
        url = "http://192.168.10.9:8080/login"

        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.9/32"])):
            dispatcher.invoke(tool.name, {"target": url}, [tool.name], task_id="nikto-url")

        self.assertEqual(calls[0][-1], url)

    def test_nikto_url_cannot_escape_task_scope(self):
        tool = RegisteredTool(
            name="nikto", binary_path="/usr/bin/nikto",
            argument_template=["-host", "{target}"], timeout_seconds=5,
            idempotent=True, risk_level="recon", requires_approval=False,
        )
        calls = []
        executor = RegisteredToolExecutor(
            {tool.name: tool}, self.state, execution_enabled=True,
            runner=lambda argv, **_kwargs: (
                calls.append(argv) or subprocess.CompletedProcess(argv, 0, "ok", "")
            ),
            target_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
        )
        dispatcher = LiveToolDispatcher(executor, {tool.name: tool})

        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.9/32"])):
            with self.assertRaisesRegex(ToolExecutionError, "outside the configured CIDR"):
                dispatcher.invoke(
                    tool.name, {"target": "http://192.168.10.10/login"},
                    [tool.name], task_id="nikto-outside-task",
                )

        self.assertEqual(calls, [])

    def test_nonzero_exit_is_returned_for_recovery_without_becoming_evidence(self):
        executor, _sandbox = self.executor(
            lambda **kwargs: subprocess.CompletedProcess([], 2, "partial", "command failed"),
        )
        dispatcher = LiveToolDispatcher(executor, {self.tool.name: self.tool})
        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.0/24"])):
            result = dispatcher.invoke(
                self.tool.name, {"target": "192.168.10.9"}, [self.tool.name], task_id="exit-task",
            )
        self.assertEqual(result["execution_status"], "failed")
        self.assertEqual(result["failure_reason"], "nonzero_exit")
        self.assertEqual(result["diagnostic"], "command failed")
        self.assertNotIn("stdout", result)
        events = self.state.list_recent_task_state_events("exit-task")
        failure = next(event for event in events if event["kind"] == "tool_execution_failed")
        self.assertEqual(failure["detail"]["returncode"], 2)

    def test_timeout_is_returned_for_recovery_without_tool_output(self):
        executor, _sandbox = self.executor(
            lambda **kwargs: subprocess.CompletedProcess([], None, "partial", "",),
        )
        # Simulate the normalized timeout result the sandbox adapter returns.
        dispatcher = LiveToolDispatcher(executor, {self.tool.name: self.tool})
        with patch.object(executor, "execute", return_value={
            "tool": self.tool.name, "returncode": None, "stdout": "partial",
            "stderr": "", "timed_out": True,
        }):
            result = dispatcher.invoke(
                self.tool.name, {"target": "192.168.10.9"}, [self.tool.name], task_id="timeout-task",
            )
        self.assertEqual(result["execution_status"], "failed")
        self.assertEqual(result["failure_reason"], "timeout")
        self.assertEqual(result["diagnostic"], "partial")
        self.assertNotIn("stdout", result)
        events = self.state.list_recent_task_state_events("timeout-task")
        failure = next(event for event in events if event["kind"] == "tool_execution_failed")
        self.assertEqual(failure["detail"]["reason"], "timeout")

    def test_output_limit_is_returned_for_recovery_without_tool_output(self):
        executor, _sandbox = self.executor(
            lambda **kwargs: _completed_with_output_limit(),
        )
        dispatcher = LiveToolDispatcher(executor, {self.tool.name: self.tool})
        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.0/24"])):
            result = dispatcher.invoke(
                self.tool.name, {"target": "192.168.10.9"},
                [self.tool.name], task_id="output-limit-task",
            )
        self.assertEqual(result["execution_status"], "failed")
        self.assertEqual(result["failure_reason"], "output_limited")
        self.assertNotIn("stdout", result)
        events = self.state.list_recent_task_state_events("output-limit-task")
        failure = next(event for event in events if event["kind"] == "tool_execution_failed")
        self.assertEqual(failure["detail"]["reason"], "output_limited")

    def test_agent_uses_alternate_registered_tool_after_recoverable_failure(self):
        class SequentialModel(ModelBackend):
            def __init__(self):
                self.calls = 0
                self.prompts = []

            def generate(self, prompt, system="", tools=None, keep_alive="5m"):
                self.calls += 1
                self.prompts.append(prompt)
                if self.calls == 1:
                    return {"content": "", "tool_calls": [{"function": {
                        "name": "gobuster", "arguments": {
                            "url": "http://192.168.10.9", "wordlist": "/missing/common.txt",
                        },
                    }}]}
                if self.calls == 2:
                    self.assert_tool_failure_visible(prompt)
                    return {"content": "", "tool_calls": [{"function": {
                        "name": "nikto", "arguments": {"target": "192.168.10.9"},
                    }}]}
                return {"content": "Gobuster lacked its wordlist; Nikto completed."}

            @staticmethod
            def assert_tool_failure_visible(prompt):
                if '"execution_status": "failed"' not in prompt or "nonzero_exit" not in prompt:
                    raise AssertionError("the agent did not receive the recoverable tool failure")

        gobuster = RegisteredTool(
            name="gobuster", binary_path="/usr/bin/gobuster",
            argument_template=["{url}", "{wordlist}"], timeout_seconds=5,
            idempotent=True, risk_level="recon", requires_approval=False,
        )
        nikto = RegisteredTool(
            name="nikto", binary_path="/usr/bin/nikto",
            argument_template=["{target}"], timeout_seconds=5,
            idempotent=True, risk_level="recon", requires_approval=False,
        )
        calls = []

        def run(argv, **_kwargs):
            calls.append(argv[0])
            if argv[0] == gobuster.binary_path:
                return subprocess.CompletedProcess(argv, 1, "", "wordlist does not exist")
            return subprocess.CompletedProcess(argv, 0, "nikto fixture result", "")

        registry = {"gobuster": gobuster, "nikto": nikto}
        executor = RegisteredToolExecutor(
            registry, self.state, execution_enabled=True, runner=run,
            target_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
        )
        dispatcher = LiveToolDispatcher(executor, registry)
        model = SequentialModel()
        logger = EventLogger(Path(self.tempdir.name) / "agent-events.sqlite3")
        agent = create_role_agent(
            "recon", model, logger=logger, allowed_tools=tuple(registry),
            tool_registry=dispatcher.model_tool_registry(registry), tool_dispatcher=dispatcher,
        )
        with task_target_scope(TargetScope(allowed_cidrs=["192.168.10.0/24"])):
            result = agent.run("Inspect 192.168.10.9", task_id="fallback-task")

        self.assertEqual(calls, [gobuster.binary_path, nikto.binary_path], result)
        self.assertEqual(model.calls, 3)
        self.assertIn("Nikto completed", result["response"])
        state_events = self.state.list_recent_task_state_events("fallback-task")
        self.assertTrue(any(event["kind"] == "tool_execution_failed" for event in state_events))
        self.assertTrue(any(
            event["kind"] == "tool_execution" and event["detail"].get("tool") == "nikto"
            for event in state_events
        ), state_events)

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
                self.prompts = []

            def generate(self, prompt, system="", tools=None, keep_alive="5m"):
                self.calls += 1
                self.prompts.append(prompt)
                if self.calls == 1:
                    return {"content": "", "tool_calls": [{"function": {
                        "name": "fixture_probe", "arguments": {"target": "192.168.10.9"},
                    }}]}
                return {"content": "The fixture source supports no additional finding [archive-source:fixture-1]."}

        class FixtureRAG:
            def query(self, _text, k=5):
                return ["Fixture reference [archive-source:fixture-1]."]

            def snapshot_info(self):
                return {"version": "fixture-v1", "collection": "fixture-docs"}

        logger = EventLogger(Path(self.tempdir.name) / "api-events.db")
        state_store = TaskStore(Path(self.tempdir.name) / "api-tasks.db")
        orchestrator = Orchestrator(logger=logger)
        model = SequentialModel()
        orchestrator.register_agent(create_role_agent(
            "recon", model, logger=logger, rag=FixtureRAG(),
        ))
        sandbox = Mock()
        sandbox.run_tool.return_value = subprocess.CompletedProcess([], 0, "fixture output", "")
        verified_file = Path(self.tempdir.name) / "verified-fixture.txt"
        verified_file.write_text("fixture", encoding="utf-8")
        with patch.dict("os.environ", {"CYBER_AGENT_ENABLE_LIVE_TOOLS": "1"}), \
                patch("framework.tools.WSLSandboxRunner", return_value=sandbox), \
                patch("framework.tools.discover_tool_registry", return_value=ToolDiscoveryResult(
                    {self.tool.name: self.tool}, {"gobuster": "wordlist is not installed"},
                )):
            app = create_app(
                orchestrator, state_store, expected_token="fixture",
                verification_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
            )
            with TestClient(app) as client:
                response = client.post("/task", headers={"X-Token": "fixture"}, json={
                    "task": "Review the authorized fixture target", "target": "192.168.10.8/30",
                    "agent": "recon", "safe_mode": False,
                    "verifications": [{"check": "file_exists", "parameters": {"path": str(verified_file)}}],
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
                status = client.get("/status", headers={"X-Token": "fixture"}).json()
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
        plan_event = next(event for event in task_events if event["kind"] == "investigation_plan_created")
        updated_event = next(event for event in task_events if event["kind"] == "investigation_plan_updated")
        self.assertEqual(plan_event["detail"]["authorized_cidrs"], ["192.168.10.8/30"])
        self.assertEqual(updated_event["detail"]["status"], "completed")
        report = record["result"]["investigation_report"]
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["retrieval_provenance"][0]["cited_citations"], ["[archive-source:fixture-1]"])
        self.assertEqual(report["verified_findings"][0]["classification"], "deterministically_verified")
        self.assertEqual(report["tool_evidence"][0]["kind"], "tool_execution")
        self.assertEqual(report["agent_assertions"][0]["classification"], "model_assertion")
        self.assertIn("<tool_output", model.prompts[1])
        self.assertEqual(status["live_tool_unavailable"], {"gobuster": "wordlist is not installed"})

    def test_live_ctf_analyst_receives_only_recon_tools_when_safe_mode_is_off(self):
        class CtfModel(ModelBackend):
            def __init__(self):
                self.calls = []

            def generate(self, prompt, system="", tools=None, keep_alive="5m"):
                self.calls.append({"prompt": prompt, "tools": tools or []})
                if len(self.calls) == 1:
                    return {"content": "", "tool_calls": [{"function": {
                        "name": "fixture_probe", "arguments": {"target": "192.168.10.8"},
                    }}]}
                return {"content": "Recorded the fixture reconnaissance output."}

        exploit_tool = RegisteredTool(
            name="fixture_exploit", binary_path="/usr/bin/fixture_exploit",
            argument_template=["{target}"], timeout_seconds=2, idempotent=False,
            risk_level="exploitation", requires_approval=True,
        )
        model = CtfModel()
        logger = EventLogger(Path(self.tempdir.name) / "ctf-events.db")
        orchestrator = Orchestrator(logger=logger)
        orchestrator.register_agent(create_role_agent("recon", StaticBackend("recon"), logger=logger))
        orchestrator.register_agent(create_role_agent("ctf_analyst", model, logger=logger))
        task_store = TaskStore(Path(self.tempdir.name) / "ctf-tasks.db")
        sandbox = Mock()
        sandbox.run_tool.return_value = subprocess.CompletedProcess([], 0, "fixture scan output", "")
        with patch.dict("os.environ", {"CYBER_AGENT_ENABLE_LIVE_TOOLS": "1"}), \
                patch("framework.tools.WSLSandboxRunner", return_value=sandbox), \
                patch("framework.tools.discover_tool_registry", return_value=ToolDiscoveryResult(
                    {self.tool.name: self.tool, exploit_tool.name: exploit_tool}, {},
                )):
            app = create_app(
                orchestrator, task_store, expected_token="fixture",
                verification_scope=TargetScope(allowed_cidrs=["192.168.10.0/24"]),
            )
            with TestClient(app) as client:
                response = client.post("/task", headers={"X-Token": "fixture"}, json={
                    "task": "Investigate this authorized CTF target", "target": "192.168.10.8",
                    "agent": "ctf_analyst", "safe_mode": False,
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
        self.assertEqual(sandbox.run_tool.call_count, 1)
        tool_names = [entry["function"]["name"] for entry in model.calls[0]["tools"]]
        self.assertEqual(tool_names, ["fixture_probe"])
        self.assertIn("fixture scan output", model.calls[1]["prompt"])

    def test_investigation_plan_rejects_forward_dependencies_and_preserves_parallelism(self):
        plan = create_investigation_plan({
            "task": "Review fixture evidence", "target": "fixture evidence",
            "agents": ["recon", "vuln_triage"], "verifications": [], "tools": None,
        }, {}, [])
        self.assertEqual(plan["route_kind"], "parallel")
        self.assertEqual([step["depends_on"] for step in plan["steps"]], [[], []])
        sequential = create_investigation_plan({
            "task": "Review fixture", "target": "fixture", "pipeline": "review",
            "verifications": [],
        }, {"review": ["recon", "vuln_triage", "report_writer"]}, [])
        self.assertEqual(sequential["route_kind"], "pipeline")
        self.assertEqual([step["depends_on"] for step in sequential["steps"]], [[], ["step_1"], ["step_2"]])
        invalid = {**plan, "steps": [
            {"id": "step_1", "agent": "recon", "depends_on": ["step_2"]},
            {"id": "step_2", "agent": "vuln_triage", "depends_on": ["step_1"]},
        ]}
        with self.assertRaisesRegex(ValueError, "earlier steps"):
            validate_investigation_plan(invalid)

    def test_investigation_plan_rejects_missing_duplicate_and_unknown_agents(self):
        base = create_investigation_plan({
            "task": "Review fixture evidence", "target": "fixture evidence",
            "agents": ["recon", "vuln_triage"], "verifications": [], "tools": None,
        }, {}, [])
        missing_dependency = {**base, "steps": [
            {"id": "step_1", "agent": "recon", "depends_on": ["missing"]},
        ]}
        with self.assertRaisesRegex(ValueError, "unknown step dependencies"):
            validate_investigation_plan(missing_dependency)

        duplicate_dependency = {**base, "steps": [
            {"id": "step_1", "agent": "recon", "depends_on": []},
            {"id": "step_2", "agent": "vuln_triage", "depends_on": ["step_1", "step_1"]},
        ]}
        with self.assertRaisesRegex(ValueError, "duplicate dependencies"):
            validate_investigation_plan(duplicate_dependency)

        with self.assertRaisesRegex(ValueError, "unknown agent"):
            create_investigation_plan({
                "task": "Review fixture evidence", "target": "fixture evidence",
                "agent": "made_up_agent", "verifications": [],
            }, {}, [], available_agents={"recon"})

    def test_report_separates_assertions_from_unpassed_verification(self):
        plan = create_investigation_plan({
            "task": "Review fixture", "target": "fixture", "agent": "recon",
            "verifications": [],
        }, {}, [])
        report = finalize_investigation_report(plan, {
            "agent": "recon", "status": "ok", "response": "Possible issue, not confirmed.",
            "verification_results": [{"check": "port_open", "passed": False}],
            "citation_validation": {
                "status": "valid", "validation_type": "citation_membership_only",
                "claim_entailment": "not_assessed", "retrieved_citations": ["[archive-source:fixture]"],
                "cited_citations": ["[archive-source:fixture]"], "unknown_citations": [],
            },
        }, [{
            "event_id": "tool-event", "kind": "tool_execution_error",
            "detail": {"tool": "fixture_probe", "error": "FileNotFoundError: missing"},
        }])
        self.assertEqual(report["agent_assertions"][0]["classification"], "model_assertion")
        self.assertEqual(report["verified_findings"], [])
        self.assertEqual(report["checks_not_passed"][0]["classification"], "not_verified")
        self.assertEqual(report["tool_evidence"][0]["error_type"], "FileNotFoundError")
        self.assertEqual(report["status"], "review_required")
        self.assertEqual(report["failed_tool_evidence"][0]["kind"], "tool_execution_error")
        self.assertEqual(report["retrieval_provenance"][0]["claim_entailment"], "not_assessed")


if __name__ == "__main__":
    unittest.main()
