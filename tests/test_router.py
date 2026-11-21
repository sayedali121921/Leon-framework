import unittest

from framework.adapters import StaticBackend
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
        self.assertEqual(result["status"], "low_confidence")

    def test_falls_back_on_invalid_model_output(self) -> None:
        result = self._orchestrator({"content": "untrusted", "confidence": 1.0}).dispatch_auto("anything")
        self.assertEqual(result["routed_to"], "general")
        self.assertEqual(result["status"], "fallback")


if __name__ == "__main__":
    unittest.main()

