import unittest
import json
import tempfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

from framework.adapters import ModelBackend, PythonFallbackSandbox
from framework.agents import make_role_agent
from framework.tools import ToolDispatcher
from framework.orchestrator import EventLogger, TaskStateStore, Watchdog


NMAP_XML = """<nmaprun><host><status state="up"/><address addr="10.0.0.7"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https"/></port></ports></host></nmaprun>"""


class ToolCallingBackend(ModelBackend):
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def generate(self, prompt: str, system: str = "", tools: list[dict[str, Any]] | None = None, keep_alive: str | int = "5m") -> dict[str, Any]:
        self.calls.append({"prompt": prompt, "system": system, "tools": tools or []})
        if len(self.calls) == 1:
            return {"content": "", "tool_calls": [{"function": {"name": "parse_nmap", "arguments": {"xml": NMAP_XML}}}]}
        return {"content": "443/tcp is open"}


class ModelToolCallTests(unittest.TestCase):
    def test_agent_executes_only_declared_model_tool_calls_in_the_sandbox(self) -> None:
        backend = ToolCallingBackend()
        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            dispatcher = ToolDispatcher(PythonFallbackSandbox())
            agent = make_role_agent(
                "recon", backend, allowed_tools=("parse_nmap",),
                sandbox=PythonFallbackSandbox(),
                tool_dispatcher=dispatcher, logger=logger,
            )
            parser_result = {"parser": "python", "host_count": 1, "hosts": [{"address": "10.0.0.7", "status": "up", "ports": [{"port": 443, "service": "https"}]}]}
            with patch.object(dispatcher, "invoke", return_value=parser_result):
                result = agent.run("summarize this scan", task_id="tool-task")
            events = logger.recent(task_id="tool-task")
            state = TaskStateStore(Path(directory) / "events.db").recent("tool-task")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["response"], "443/tcp is open")
        self.assertEqual(backend.calls[0]["tools"][0]["function"]["name"], "parse_nmap")
        self.assertIn("<tool_output", backend.calls[1]["prompt"])
        tool_event = next(event for event in events if event.component == "tool:parse_nmap")
        self.assertEqual(tool_event.status, "ok")
        self.assertEqual(tool_event.detail["result"]["hosts"][0]["ports"][0]["service"], "https")
        tool_state = [event for event in state if event["kind"] == "tool_result"]
        self.assertEqual(tool_state[0]["detail"]["result"]["hosts"][0]["ports"][0]["service"], "https")

    def test_duplicate_identical_tool_requests_are_blocked(self) -> None:
        dispatcher = ToolDispatcher(PythonFallbackSandbox())
        agent = make_role_agent(
            "recon", ToolCallingBackend(), allowed_tools=("parse_nmap",),
            sandbox=PythonFallbackSandbox(), tool_dispatcher=dispatcher,
        )
        parser_result = {"parser": "python", "host_count": 0, "hosts": []}
        request = {"tool": "parse_nmap", "payload": {"xml": "<nmaprun/>"}}
        with patch.object(dispatcher, "invoke", return_value=parser_result) as invoke:
            result = agent.run("scan", tool_requests=[request, request])
        self.assertEqual(invoke.call_count, 1)
        self.assertEqual(result["failure_class"], "repetition_limit")

    def test_deterministic_tool_result_verifier_rejects_invalid_counts(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid result shape"):
            ToolDispatcher._verify_result("parse_pcap", {"packet_count": -1, "captured_bytes": 3})

    def test_tool_timeout_is_selected_from_per_tool_policy(self) -> None:
        class CapturingSandbox:
            timeout = None

            def execute(self, cmd, timeout=10, max_mem_mb=256, input_data=None):
                self.timeout = timeout
                return json.dumps({"parser": "python", "host_count": 0, "hosts": []})

        sandbox = CapturingSandbox()
        dispatcher = ToolDispatcher(sandbox, timeouts={"parse_nmap": 17})
        dispatcher.invoke("parse_nmap", {"xml": "<nmaprun/>"}, ["parse_nmap"])
        self.assertEqual(sandbox.timeout, 17)
        self.assertEqual(dispatcher.MAX_AUTOMATIC_RETRIES, 0)

    def test_dispatcher_caches_repeated_verified_parser_results(self) -> None:
        class CountingSandbox:
            calls = 0

            def execute(self, cmd, timeout=10, max_mem_mb=256, input_data=None):
                self.calls += 1
                return json.dumps({"parser": "python", "host_count": 0, "hosts": []})

        sandbox = CountingSandbox()
        dispatcher = ToolDispatcher(sandbox)
        first = dispatcher.invoke("parse_nmap", {"xml": "<nmaprun/>"}, ["parse_nmap"])
        second = dispatcher.invoke("parse_nmap", {"xml": "<nmaprun/>"}, ["parse_nmap"])
        self.assertEqual(sandbox.calls, 1)
        self.assertEqual(first, second)

    def test_watchdog_halts_looping_agent_after_repeated_no_information(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            logger = EventLogger(Path(directory) / "events.db")
            dispatcher = ToolDispatcher(PythonFallbackSandbox())
            agent = make_role_agent(
                "recon", ModelBackendForTest(), allowed_tools=("parse_nmap",),
                sandbox=PythonFallbackSandbox(), tool_dispatcher=dispatcher, logger=logger,
            )
            agent.watchdog = Watchdog(max_command_retries=3, repetition_window=5)
            request = {"tool": "parse_nmap", "payload": {"xml": "<nmaprun/>"}}
            stable_result = {"parser": "python", "host_count": 0, "hosts": []}
            with patch.object(dispatcher, "invoke", return_value=stable_result) as invoke:
                first = agent.run("analyze input", tool_requests=[request], task_id="loop")
                second = agent.run("analyze input", tool_requests=[request], task_id="loop")
                third = agent.run("analyze input", tool_requests=[request], task_id="loop")
            history = TaskStateStore(Path(directory) / "events.db").get_task_state("loop")

        self.assertEqual(first["status"], "ok")
        self.assertEqual(second["status"], "ok")
        self.assertEqual(third["failure_class"], "watchdog_limit")
        self.assertEqual(invoke.call_count, 2)
        self.assertTrue(any(event["event_type"] == "watchdog_triggered" for event in history))


class ModelBackendForTest(ModelBackend):
    def generate(self, prompt, system="", tools=None, keep_alive="5m"):
        return {"content": "analysis complete"}


if __name__ == "__main__":
    unittest.main()
