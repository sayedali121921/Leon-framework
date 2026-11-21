import unittest
from typing import Any

from framework.adapters import ModelBackend, PythonFallbackSandbox
from framework.agents import make_role_agent
from framework.tools import ToolDispatcher


NMAP_XML = """<nmaprun><host><status state="up"/><address addr="10.0.0.7"/>
<ports><port protocol="tcp" portid="443"><state state="open"/>
<service name="https"/></port></ports></host></nmaprun>"""


class ToolCallingBackend(ModelBackend):
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def generate(self, prompt: str, system: str = "", tools: list[dict[str, Any]] | None = None, keep_alive: str | int = "5m") -> dict[str, Any]:
        self.calls.append({"system": system, "tools": tools or []})
        if len(self.calls) == 1:
            return {"content": "", "tool_calls": [{"function": {"name": "parse_nmap", "arguments": {"xml": NMAP_XML}}}]}
        return {"content": "443/tcp is open"}


class ModelToolCallTests(unittest.TestCase):
    def test_agent_executes_only_declared_model_tool_calls_in_the_sandbox(self) -> None:
        backend = ToolCallingBackend()
        agent = make_role_agent(
            "recon",
            backend,
            allowed_tools=("parse_nmap",),
            sandbox=PythonFallbackSandbox(),
            tool_dispatcher=ToolDispatcher(PythonFallbackSandbox()),
        )

        result = agent.run("summarize this scan")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["response"], "443/tcp is open")
        self.assertEqual(backend.calls[0]["tools"][0]["function"]["name"], "parse_nmap")
        self.assertIn('"service": "https"', backend.calls[1]["system"])


if __name__ == "__main__":
    unittest.main()
