import unittest
from unittest.mock import patch

from framework.adapters import ModelBackend, PythonFallbackSandbox
from framework.agents import create_role_agent
from framework.tools import ToolDispatcher


class RepeatingToolBackend(ModelBackend):
    def __init__(self):
        self.calls = []

    def generate(self, prompt, system="", tools=None, keep_alive="5m"):
        self.calls.append({"prompt": prompt, "tools": tools or []})
        if len(self.calls) <= 2:
            return {
                "content": "",
                "tool_calls": [{"function": {"name": "parse_nmap", "arguments": {"xml": "<nmaprun/>"}}}],
            }
        return {"content": "The single scan result was reviewed."}


class RepeatedToolRequestTests(unittest.TestCase):
    def test_model_repeat_is_not_reexecuted_and_agent_returns_final_interpretation(self):
        backend = RepeatingToolBackend()
        sandbox = PythonFallbackSandbox()
        dispatcher = ToolDispatcher(sandbox)
        agent = create_role_agent(
            "recon", backend, allowed_tools=("parse_nmap",),
            sandbox=sandbox, tool_dispatcher=dispatcher,
        )
        parsed = {"parser": "python", "host_count": 1, "hosts": [{"address": "10.0.0.7", "status": "up", "ports": []}]}

        with patch.object(dispatcher, "invoke", return_value=parsed) as invoke:
            result = agent.run("Review the authorized scan results.", task_id="repeat-tool")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["response"], "The single scan result was reviewed.")
        self.assertEqual(invoke.call_count, 1)
        self.assertEqual(backend.calls[2]["tools"], [])
        self.assertIn("repeated identical tool request was blocked", backend.calls[2]["prompt"])
        self.assertIn("only execution", backend.calls[2]["prompt"])


if __name__ == "__main__":
    unittest.main()
