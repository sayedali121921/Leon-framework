import tempfile
import unittest
from pathlib import Path

from framework.adapters import InMemoryRAG, StaticBackend
from framework.bootstrap import build_orchestrator
from framework.config.loader import AgentConfig, AppConfig, RAGConfig
from framework.orchestrator import EventLogger


class BootstrapTests(unittest.TestCase):
    def test_builds_configured_catalog_and_general_fallback(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "fast": "fast", "general": "general"},
            rag_sources={"mitre": RAGConfig("mitre", "chroma", Path("fixture"), "mitre")},
            agents={"recon": AgentConfig("recon", "fast", "mitre", ("parse_nmap",))},
        )
        with tempfile.TemporaryDirectory() as directory:
            runtime = build_orchestrator(
                config,
                EventLogger(Path(directory) / "events.db"),
                model_factory=lambda name: StaticBackend({"content": "recon", "confidence": 0.9}),
                rag_factory=lambda collection, path: InMemoryRAG([collection]),
            )
        self.assertEqual(set(runtime.agents), {"recon", "general"})
        self.assertEqual(runtime.agents["recon"].allowed_tools, ("parse_nmap",))


if __name__ == "__main__":
    unittest.main()

