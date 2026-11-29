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
        self.assertIsNone(result["routed_to"])
        self.assertEqual(result["route_status"], "low_confidence")
        self.assertTrue(result["review_required"])

    def test_low_confidence_escalates_to_configured_planner(self) -> None:
        orchestrator = self._orchestrator({"content": '{"agent":"recon","confidence":0.2}'})
        planner = make_role_agent("planner", StaticBackend("review the scope first"))
        orchestrator.register(planner)
        orchestrator.low_confidence_agent = "planner"

        result = orchestrator.dispatch_auto("ambiguous input")

        self.assertEqual(result["routed_to"], "planner")
        self.assertEqual(result["route_status"], "low_confidence")
        self.assertEqual(result["status"], "ok")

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
        backend = OllamaBackend("qwen3-router", num_ctx=4096)
        with patch.object(backend, "_client", return_value=client):
            result = backend.generate_structured("task", "system", {"type": "object"})
        self.assertEqual(result["content"], '{"agent":"recon","confidence":0.9}')
        self.assertEqual(client.parameters["format"], {"type": "object"})
        self.assertIn("/no_think", client.parameters["messages"][-1]["content"])

    def test_router_prompt_includes_agent_role_descriptions(self) -> None:
        backend = StaticBackend('{"agent":"recon","confidence":0.9}')
        orchestrator = self._orchestrator({"content": '{"agent":"recon","confidence":0.9}'})
        orchestrator._router_model = backend

        orchestrator.route("summarize the supplied Nmap scan")

        self.assertIn("reconnaissance", backend.calls[0]["prompt"].casefold())

    def test_router_bounds_ollama_generation(self) -> None:
        class FakeClient:
            parameters = None

            def chat(self, **parameters):
                self.parameters = parameters
                return {"message": {"content": '{"agent":"recon","confidence":0.9}'} }

        client = FakeClient()
        backend = OllamaBackend("qwen3-router", num_ctx=4096)
        orchestrator = Orchestrator(router_model=backend)
        orchestrator.register(make_role_agent("general", StaticBackend("general answer")))
        orchestrator.register(make_role_agent("recon", StaticBackend("recon answer")))
        with patch.object(backend, "_client", return_value=client):
            result = orchestrator.route("summarize this scan")

        self.assertEqual(result[0], "recon")
        self.assertEqual(client.parameters["options"], {"num_ctx": 4096, "num_predict": 64, "temperature": 0})


if __name__ == "__main__":
    unittest.main()
