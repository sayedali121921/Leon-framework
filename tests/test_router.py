import io
import hashlib
from pathlib import Path
import json
import tempfile
import unittest
from unittest.mock import patch

from framework.adapters import LlamaServerBackend, StaticBackend
from framework.agents import create_role_agent
from framework.orchestrator import Orchestrator


class RouterTests(unittest.TestCase):
    def _orchestrator(self, decision: dict[str, object]) -> Orchestrator:
        orchestrator = Orchestrator(router_model=StaticBackend(decision), confidence_threshold=0.6)
        orchestrator.register_agent(create_role_agent("general", StaticBackend("general answer")))
        orchestrator.register_agent(create_role_agent("recon", StaticBackend("recon answer")))
        return orchestrator

    def test_dispatches_confident_specialist(self) -> None:
        result = self._orchestrator({"content": "recon", "confidence": 0.9}).dispatch_routed_task("summarize this scan")
        self.assertEqual(result["routed_to"], "recon")
        self.assertEqual(result["status"], "ok")

    def test_falls_back_on_low_confidence(self) -> None:
        result = self._orchestrator({"content": "recon", "confidence": 0.1}).dispatch_routed_task("ambiguous input")
        self.assertIsNone(result["routed_to"])
        self.assertEqual(result["route_status"], "low_confidence")
        self.assertTrue(result["review_required"])

    def test_low_confidence_escalates_to_configured_planner(self) -> None:
        orchestrator = self._orchestrator({"content": '{"agent":"recon","confidence":0.2}'})
        planner = create_role_agent("planner", StaticBackend("review the scope first"))
        orchestrator.register_agent(planner)
        orchestrator.low_confidence_agent = "planner"

        result = orchestrator.dispatch_routed_task("ambiguous input")

        self.assertEqual(result["routed_to"], "planner")
        self.assertEqual(result["route_status"], "low_confidence")
        self.assertEqual(result["status"], "ok")

    def test_falls_back_on_invalid_model_output(self) -> None:
        result = self._orchestrator({"content": "untrusted", "confidence": 1.0}).dispatch_routed_task("anything")
        self.assertEqual(result["routed_to"], "general")
        self.assertEqual(result["route_status"], "fallback")

    def test_falls_back_when_structured_confidence_is_out_of_range(self) -> None:
        orchestrator = self._orchestrator({"content": '{"agent":"recon","confidence":90}'})

        result = orchestrator.dispatch_routed_task("summarize this scan")

        self.assertEqual(result["routed_to"], "general")
        self.assertEqual(result["route_status"], "fallback")
        self.assertEqual(result["confidence"], 0.0)

    def test_llama_server_router_requests_schema_constrained_json(self) -> None:
        schema = {"type": "object", "properties": {"agent": {"type": "string"}}, "required": ["agent"]}
        payload = {"choices": [{"message": {"content": '{"agent":"recon"}'}}]}
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend("http://127.0.0.1:8080", "qwen3-router", directory, num_ctx=4096,
                                          model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest())
            with patch("framework.adapters.model_adapter.urlopen", return_value=io.BytesIO(json.dumps(payload).encode())) as open_url:
                result = backend.generate_structured("task", "system", schema)
        sent = json.loads(open_url.call_args.args[0].data)
        self.assertEqual(result["content"], '{"agent":"recon"}')
        self.assertEqual(open_url.call_args.args[0].full_url, "http://127.0.0.1:8080/v1/chat/completions")
        self.assertEqual(sent["response_format"]["json_schema"]["schema"], schema)
        self.assertEqual(sent["messages"][0], {"role": "system", "content": "system"})

    def test_router_prompt_includes_agent_role_descriptions(self) -> None:
        backend = StaticBackend('{"agent":"recon","confidence":0.9}')
        orchestrator = self._orchestrator({"content": '{"agent":"recon","confidence":0.9}'})
        orchestrator._router_model = backend

        orchestrator.route_task("summarize the supplied Nmap scan")

        self.assertIn("reconnaissance", backend.calls[0]["prompt"].casefold())

    def test_router_bounds_llama_server_generation(self) -> None:
        payload = {"choices": [{"message": {"content": '{"agent":"recon","confidence":0.9}'}}]}
        with tempfile.TemporaryDirectory() as directory:
            model = Path(directory) / "model.gguf"
            model.write_bytes(b"fixture")
            backend = LlamaServerBackend("http://127.0.0.1:8080", "qwen3-router", directory, num_ctx=4096,
                                          model_path=model, model_sha256=hashlib.sha256(b"fixture").hexdigest())
            orchestrator = Orchestrator(router_model=backend)
            orchestrator.register_agent(create_role_agent("general", StaticBackend("general answer")))
            orchestrator.register_agent(create_role_agent("recon", StaticBackend("recon answer")))
            with patch("framework.adapters.model_adapter.urlopen", return_value=io.BytesIO(json.dumps(payload).encode())) as open_url:
                result = orchestrator.route_task("summarize this scan")

        self.assertEqual(result[0], "recon")
        sent = json.loads(open_url.call_args.args[0].data)
        self.assertEqual(sent["max_tokens"], 64)
        self.assertEqual(sent["temperature"], 0)


if __name__ == "__main__":
    unittest.main()
