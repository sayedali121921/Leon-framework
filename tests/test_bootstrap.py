import tempfile
import unittest
from pathlib import Path
import hashlib

from framework.adapters import InMemoryRAG, RAGError, StaticBackend
from framework.adapters import LlamaServerBackend
from framework.bootstrap import build_orchestrator
from framework.config.loader import AgentConfig, AppConfig, RAGConfig, load_config
from framework.orchestrator import EventLogger


class BootstrapTests(unittest.TestCase):
    def test_small_context_pipeline_agents_use_bounded_rag_chunks(self) -> None:
        config = load_config(Path(__file__).parents[1] / "framework" / "config", "local")

        for name in ("general", "recon", "report_writer"):
            with self.subTest(agent=name):
                self.assertLessEqual(config.agents[name].rag_chunk_tokens, 256)

    def test_selects_llama_server_backend_from_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.gguf"
            path.write_bytes(b"small test model")
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            config = AppConfig(
                models={"orchestrator": "router", "general": "general"},
                model_paths={"orchestrator": path, "general": path},
                model_hashes={"orchestrator": digest, "general": digest},
                rag_sources={}, agents={},
            )
            runtime = build_orchestrator(config, EventLogger(Path(directory) / "events.db"))
        self.assertIsInstance(runtime._router_model, LlamaServerBackend)

    def test_rejects_model_hash_mismatch_before_request(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "model.gguf"
            path.write_bytes(b"corrupted model")
            backend = LlamaServerBackend("http://127.0.0.1:8080", "router", model_path=path, model_sha256="0" * 64)
            with self.assertRaisesRegex(RuntimeError, "integrity check failed"):
                backend._verify_model_pin()

    def test_shipped_agent_registry_supplies_templates_tools_and_fallbacks(self) -> None:
        config = load_config(Path(__file__).parents[1] / "framework" / "config")
        with tempfile.TemporaryDirectory() as directory:
            runtime = build_orchestrator(
                config,
                EventLogger(Path(directory) / "events.db"),
                model_factory=lambda name: StaticBackend("answer"),
                rag_factory=lambda collection, path: InMemoryRAG([collection]),
            )

        self.assertIn("recon", runtime.agents)
        self.assertIn("ctf_analyst", runtime.agents)
        self.assertEqual(runtime.agents["ctf_analyst"].allowed_tools, ())
        self.assertIn("CTF and isolated-lab challenge analyst", runtime.agents["ctf_analyst"].role_prompt)
        self.assertIn("Never report a flag unless its value appears in recorded evidence", runtime.agents["ctf_analyst"].role_prompt)
        self.assertEqual(runtime.agents["recon"].swap_group, "swappable")
        self.assertEqual(runtime.agents["recon"].idempotent_tools, ("parse_nmap", "parse_pcap"))
        self.assertIn("secure-code reviewer", runtime.agents["code_auditor"].role_prompt)
        self.assertEqual(runtime.fallback_chains["vuln_triage"], ("threat_intel", "general"))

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
            found, _ = runtime.agents["coder"]._retrieve_rag_documents("evidence")

        self.assertEqual(found, ["ExploitDB PoC evidence"])
        self.assertEqual(runtime.agents["coder"].rag.documents, documents["exploitdb"])

    def test_new_mock_agent_is_loaded_and_routed_from_yaml_only(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            config_dir = project / "framework" / "config"
            template = project / "framework" / "config" / "templates" / "mock.md"
            config_dir.mkdir(parents=True)
            template.parent.mkdir(parents=True)
            (config_dir / "base.yaml").write_text(
                "models: {orchestrator: router, general: general, fast: fast}\n"
                "agent_registry: agents.yaml\n"
                "agents: {}\n",
                encoding="utf-8",
            )
            (config_dir / "local.yaml").write_text("bind_host: 127.0.0.1\n", encoding="utf-8")
            (config_dir / "agents.yaml").write_text(
                "tools: {}\n"
                "agents:\n"
                "  general: {role: general, model: general, swap_group: resident, fallback_chain: [], tools: [], idempotent_tools: [], rag_scope: [], template_path: framework/config/templates/mock.md}\n"
                "  mock_reviewer: {role: general, model: fast, swap_group: swappable, fallback_chain: [general], tools: [], idempotent_tools: [], rag_scope: [], template_path: framework/config/templates/mock.md}\n",
                encoding="utf-8",
            )
            template.write_text("A YAML-added mock reviewer.", encoding="utf-8")
            config = load_config(config_dir)
            logger = EventLogger(project / "events.db")
            runtime = build_orchestrator(
                config, logger,
                model_factory=lambda name: StaticBackend(
                    '{"agent":"mock_reviewer","confidence":0.95}' if name == "router" else "mock response"
                ),
            )
            result = runtime.dispatch_routed_task("route to mock reviewer")

        self.assertEqual(result["routed_to"], "mock_reviewer")
        self.assertEqual(result["response"], "mock response")
        self.assertEqual(runtime.agents["mock_reviewer"].role_prompt, "A YAML-added mock reviewer.")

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
