import tempfile
import unittest
from pathlib import Path

from framework.adapters import InMemoryRAG, RAGError, StaticBackend
from framework.adapters import LlamaServerBackend
from framework.bootstrap import build_orchestrator
from framework.config.loader import AgentConfig, AppConfig, RAGConfig
from framework.orchestrator import EventLogger


class BootstrapTests(unittest.TestCase):
    def test_selects_llama_server_backend_from_config(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "general": "general"},
            rag_sources={}, agents={}, model_backend="llama_server",
        )
        with tempfile.TemporaryDirectory() as directory:
            runtime = build_orchestrator(config, EventLogger(Path(directory) / "events.db"))
        self.assertIsInstance(runtime._router_model, LlamaServerBackend)

    def test_agent_rag_scope_excludes_unconfigured_collections(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "general": "general", "fast": "fast"},
            rag_sources={
                "attack": RAGConfig("attack", "chroma", Path("attack"), "attack"),
                "exploitdb": RAGConfig("exploitdb", "chroma", Path("exploitdb"), "exploitdb"),
            },
            agents={"coder": AgentConfig("coder", "fast", rag_scope=("exploitdb",), rag_chunk_tokens=30)},
        )
        documents = {
            "attack": ["ATT&CK-only technique evidence"],
            "exploitdb": ["ExploitDB PoC evidence"],
        }
        with tempfile.TemporaryDirectory() as directory:
            runtime = build_orchestrator(
                config,
                EventLogger(Path(directory) / "events.db"),
                model_factory=lambda name: StaticBackend("answer"),
                rag_factory=lambda collection, path: InMemoryRAG(documents[collection]),
            )
            found, _ = runtime.agents["coder"]._retrieve("evidence")

        self.assertEqual(found, ["ExploitDB PoC evidence"])
        self.assertEqual(runtime.agents["coder"].rag.documents, documents["exploitdb"])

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

    def test_keeps_runtime_available_when_a_local_snapshot_is_missing(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "fast": "fast", "general": "general"},
            rag_sources={"mitre": RAGConfig("mitre", "chroma", Path("missing"), "mitre")},
            agents={"recon": AgentConfig("recon", "fast", "mitre")},
        )
        with tempfile.TemporaryDirectory() as directory:
            runtime = build_orchestrator(
                config, EventLogger(Path(directory) / "events.db"),
                model_factory=lambda name: StaticBackend("answer"),
                rag_factory=lambda collection, path: (_ for _ in ()).throw(RAGError("snapshot absent")),
            )
            result = runtime.agents["recon"].run("scan")
        self.assertEqual(result["status"], "error")

    def test_builds_agent_roles_from_yaml_catalog_without_python_class_registration(self) -> None:
        config = AppConfig(
            models={"orchestrator": "router", "fast": "fast", "general": "general"},
            rag_sources={},
            agents={"custom_reviewer": AgentConfig("custom_reviewer", "fast", role="code_auditor")},
        )
        with tempfile.TemporaryDirectory() as directory:
            runtime = build_orchestrator(
                config, EventLogger(Path(directory) / "events.db"),
                model_factory=lambda name: StaticBackend("answer"),
            )
        self.assertEqual(runtime.agents["custom_reviewer"].name, "custom_reviewer")
        self.assertIn("secure-code reviewer", runtime.agents["custom_reviewer"].role_prompt)


if __name__ == "__main__":
    unittest.main()
