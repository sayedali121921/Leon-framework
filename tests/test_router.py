import unittest
from unittest.mock import patch

from framework.adapters import OllamaBackend, StaticBackend
from framework.agents import make_role_agent
from framework.orchestrator import Orchestrator


class RouterTests(unittest.TestCase):
    def _orchestrator(self, decision: dict[str, object]) -> Orchestrator:
        orchestrator = Orchestrator(router_model=StaticBackend(decision), confidence_threshold=0.6)
        orchestrator.register(make_role_agent("general", StaticBackend("general answer")))
        orchestrator.register(make_role_agent("recon", StaticBackend("recon answer")))
        return orchestrator

    def test_dispatches_confident_specialist(self) -> None:
        result = self._orchestrator({"content": "recon", "confidence": 0.9}).dispatch_auto("summarize this scan")
        self.assertEqual(result["routed_to"], "recon")
        self.assertEqual(result["status"], "ok")

    def test_falls_back_on_low_confidence(self) -> None:
        result = self._orchestrator({"content": "recon", "confidence": 0.1}).dispatch_auto("ambiguous input")
        self.assertEqual(result["routed_to"], "general")
        self.assertEqual(result["route_status"], "low_confidence")

    def test_falls_back_on_invalid_model_output(self) -> None:
        result = self._orchestrator({"content": "untrusted", "confidence": 1.0}).dispatch_auto("anything")
        self.assertEqual(result["routed_to"], "general")
        self.assertEqual(result["route_status"], "fallback")

    def test_falls_back_when_structured_confidence_is_out_of_range(self) -> None:
        orchestrator = self._orchestrator({"content": '{"agent":"recon","confidence":90}'})

        result = orchestrator.dispatch_auto("summarize this scan")

        self.assertEqual(result["routed_to"], "general")
        self.assertEqual(result["route_status"], "fallback")
        self.assertEqual(result["confidence"], 0.0)

    def test_ollama_router_requests_schema_constrained_json(self) -> None:
        class FakeClient:
            parameters = None

            def chat(self, **parameters):
                self.parameters = parameters
                return {"message": {"content": '{"agent":"recon","confidence":0.9}'}}

        client = FakeClient()
        backend = OllamaBackend("router", num_ctx=4096)
        with patch.object(backend, "_client", return_value=client):
            result = backend.generate_structured("task", "system", {"type": "object"})
        self.assertEqual(result["content"], '{"agent":"recon","confidence":0.9}')
        self.assertEqual(client.parameters["format"], {"type": "object"})


if __name__ == "__main__":
    unittest.main()
